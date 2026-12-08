use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sdk_auth_core::{AttemptDecision, AttemptKey, LoginAttemptPolicy, RateLimitStore};
use sdk_auth_error::AuthError;
use sdk_auth_types::RealmId;
use sqlx::{PgConnection, Row as _};

use crate::{PostgresAuthStore, mapping};

#[async_trait]
impl RateLimitStore for PostgresAuthStore {
    async fn record_login_attempt(
        &self,
        realm_id: RealmId,
        subject: &str,
        network_hash: Option<&str>,
        now: DateTime<Utc>,
        policy: LoginAttemptPolicy,
    ) -> Result<AttemptDecision, AuthError> {
        let mut transaction = self.pool.begin().await.map_err(mapping::storage)?;
        let account =
            update_attempt(&mut transaction, realm_id, subject, "account", now, policy).await?;
        let network = if let Some(network_hash) = network_hash {
            Some(
                update_attempt(
                    &mut transaction,
                    realm_id,
                    network_hash,
                    "network",
                    now,
                    policy,
                )
                .await?,
            )
        } else {
            None
        };
        transaction.commit().await.map_err(mapping::storage)?;
        Ok(network.map_or(account, |network| account.later(network)))
    }

    async fn clear_login_attempts(
        &self,
        realm_id: RealmId,
        subject: &str,
    ) -> Result<(), AuthError> {
        sqlx::query(
            "DELETE FROM login_attempts WHERE realm_id=$1 AND subject=$2 AND scope='account'",
        )
        .bind(realm_id.as_uuid())
        .bind(subject)
        .execute(&self.pool)
        .await
        .map(|_| ())
        .map_err(mapping::storage)
    }

    async fn release_network_attempt(
        &self,
        realm_id: RealmId,
        network_hash: &str,
        attempted_at: DateTime<Utc>,
        policy: LoginAttemptPolicy,
    ) -> Result<(), AuthError> {
        let mut transaction = self.pool.begin().await.map_err(mapping::storage)?;
        release_attempt(
            &mut transaction,
            realm_id,
            network_hash,
            "network",
            attempted_at,
            policy,
        )
        .await?;
        transaction.commit().await.map_err(mapping::storage)
    }

    async fn record_attempts(
        &self,
        realm_id: RealmId,
        keys: &[AttemptKey<'_>],
        now: DateTime<Utc>,
    ) -> Result<AttemptDecision, AuthError> {
        let keys = lock_order(keys);
        if keys.is_empty() {
            return Ok(AttemptDecision::Allowed);
        }
        let subjects: Vec<&str> = keys.iter().map(|key| key.subject).collect();
        let mut windows = Vec::with_capacity(keys.len());
        let mut limits = Vec::with_capacity(keys.len());
        let mut lockouts = Vec::with_capacity(keys.len());
        let mut progressive = Vec::with_capacity(keys.len());
        for key in &keys {
            windows.push(micros(key.policy.window)?);
            limits.push(
                i32::try_from(key.policy.max_failures).map_err(|_| AuthError::invalid_input())?,
            );
            lockouts.push(micros(key.policy.lockout)?);
            progressive.push(key.policy.progressive);
        }
        // One autocommit statement, the same rules as `advance`:
        // - `locked` takes the existing rows in subject order, the order
        //   `settle_attempts` uses, and reads their latest versions;
        // - if any key is still cooling down nothing is written, so a refused
        //   request leaves every counter as it was;
        // - a row another request created after this statement's snapshot is
        //   not in `locked`, but the upsert meets its latest version under the
        //   row lock: the `WHERE` leaves it untouched while it cools down, and
        //   it is then missing from `RETURNING` (handled below);
        // - otherwise the upsert creates missing keys with this attempt and
        //   advances the others: keep attempts inside the window (a fixed
        //   lockout that ended starts over), append this one, and start a
        //   cooldown over the limit (2^(n-1) s capped at the lockout when
        //   progressive).
        let rows = sqlx::query(concat!(
            "WITH k AS (SELECT * FROM unnest($2::text[],$3::bigint[],$4::int[],$5::bigint[],$6::bool[]) WITH ORDINALITY ",
            "AS k(subject,window_micros,max_failures,lockout_micros,progressive,position)), ",
            "locked AS (SELECT subject,blocked_until FROM login_attempts ",
            "WHERE realm_id=$1 AND scope='account' AND subject=ANY($2::text[]) ORDER BY subject FOR UPDATE), ",
            "refused AS (SELECT max(blocked_until) AS until FROM locked WHERE blocked_until>$7), ",
            "recorded AS (INSERT INTO login_attempts AS l (realm_id,subject,scope,attempts) ",
            "SELECT $1,k.subject,'account',ARRAY[$7::timestamptz] FROM k WHERE (SELECT until FROM refused) IS NULL ORDER BY k.position ",
            "ON CONFLICT (realm_id,subject,scope) DO UPDATE SET (attempts,blocked_until)=(",
            "SELECT n.attempts,CASE WHEN cardinality(n.attempts)>k.max_failures THEN $7+CASE WHEN k.progressive ",
            "THEN LEAST(make_interval(secs=>power(2,LEAST(cardinality(n.attempts)-k.max_failures-1,30))),k.lockout_micros*interval '1 microsecond') ",
            "ELSE k.lockout_micros*interval '1 microsecond' END END ",
            "FROM k CROSS JOIN LATERAL (SELECT array_append(COALESCE(array_agg(a.ts ORDER BY a.ord) ",
            "FILTER (WHERE a.ts>=$7-k.window_micros*interval '1 microsecond'),'{}'::timestamptz[]),$7) AS attempts ",
            "FROM unnest(CASE WHEN l.blocked_until IS NOT NULL AND NOT k.progressive THEN '{}'::timestamptz[] ELSE l.attempts END) ",
            "WITH ORDINALITY AS a(ts,ord)) n WHERE k.subject=EXCLUDED.subject) ",
            "WHERE l.blocked_until IS NULL OR l.blocked_until<=$7 RETURNING l.subject,l.blocked_until) ",
            "SELECT subject,blocked_until,NULL::timestamptz AS refused FROM recorded ",
            "UNION ALL SELECT NULL,NULL,until FROM refused WHERE until IS NOT NULL",
        ))
        .bind(realm_id.as_uuid())
        .bind(&subjects)
        .bind(windows)
        .bind(limits)
        .bind(lockouts)
        .bind(progressive)
        .bind(now)
        .fetch_all(&self.pool)
        .await
        .map_err(mapping::storage)?;
        for row in &rows {
            if let Some(until) = row
                .try_get::<Option<DateTime<Utc>>, _>("refused")
                .map_err(mapping::storage)?
            {
                return Ok(AttemptDecision::BlockedUntil(until));
            }
        }
        let mut decision = AttemptDecision::Allowed;
        let mut cooling = Vec::new();
        for key in &keys {
            let Some(row) = rows.iter().find(|row| {
                row.try_get::<Option<&str>, _>("subject")
                    .is_ok_and(|subject| subject == Some(key.subject))
            }) else {
                cooling.push(key.subject);
                continue;
            };
            let blocked: Option<DateTime<Utc>> =
                row.try_get("blocked_until").map_err(mapping::storage)?;
            // A progressive key lets the attempt that starts a cooldown through;
            // a fixed lockout refuses the attempt that crosses the limit.
            if let (Some(until), false) = (blocked, key.policy.progressive) {
                decision = decision.later(AttemptDecision::BlockedUntil(until));
            }
        }
        if !cooling.is_empty() {
            // Keys the upsert found cooling down: a race with the request that
            // locked them, so this extra read is rare. The other keys of this
            // request were counted, which only makes the limit stricter.
            let until: Option<DateTime<Utc>> = sqlx::query_scalar(
                "SELECT max(blocked_until) FROM login_attempts WHERE realm_id=$1 AND scope='account' AND subject=ANY($2::text[])",
            )
            .bind(realm_id.as_uuid())
            .bind(&cooling)
            .fetch_one(&self.pool)
            .await
            .map_err(mapping::storage)?;
            // Cleared in the meantime: still refuse this attempt.
            decision = decision.later(AttemptDecision::BlockedUntil(until.unwrap_or(now)));
        }
        Ok(decision)
    }

    async fn release_attempts(
        &self,
        realm_id: RealmId,
        keys: &[AttemptKey<'_>],
        attempted_at: DateTime<Utc>,
    ) -> Result<(), AuthError> {
        let keys = lock_order(keys);
        let mut transaction = self.pool.begin().await.map_err(mapping::storage)?;
        for key in &keys {
            release_attempt(
                &mut transaction,
                realm_id,
                key.subject,
                "account",
                attempted_at,
                key.policy,
            )
            .await?;
        }
        transaction.commit().await.map_err(mapping::storage)
    }

    async fn settle_attempts(
        &self,
        realm_id: RealmId,
        release: &[AttemptKey<'_>],
        clear: &[&str],
        attempted_at: DateTime<Utc>,
    ) -> Result<(), AuthError> {
        let release: Vec<&AttemptKey<'_>> = lock_order(release)
            .into_iter()
            .filter(|key| !clear.contains(&key.subject))
            .collect();
        let mut locked: Vec<&str> = release.iter().map(|key| key.subject).collect();
        locked.extend_from_slice(clear);
        locked.sort_unstable();
        locked.dedup();
        if locked.is_empty() {
            return Ok(());
        }
        let released: Vec<&str> = release.iter().map(|key| key.subject).collect();
        let windows = release
            .iter()
            .map(|key| {
                key.policy
                    .window
                    .num_microseconds()
                    .ok_or_else(AuthError::invalid_input)
            })
            .collect::<Result<Vec<i64>, AuthError>>()?;
        // One statement. `locked` takes the row locks in subject order, the
        // same order as `record_attempts`; the main query reads it whole
        // before the unreferenced data-modifying CTEs run.
        sqlx::query(concat!(
            "WITH locked AS (SELECT subject,attempts,blocked_until FROM login_attempts ",
            "WHERE realm_id=$1 AND scope='account' AND subject=ANY($2::text[]) ORDER BY subject FOR UPDATE), ",
            "kept AS (SELECT l.subject,COALESCE((SELECT array_agg(a.ts ORDER BY a.ord) FROM unnest(l.attempts) WITH ORDINALITY AS a(ts,ord) ",
            "WHERE a.ts>=$5-k.window_micros*interval '1 microsecond' AND a.ord IS DISTINCT FROM ",
            "(SELECT max(b.ord) FROM unnest(l.attempts) WITH ORDINALITY AS b(ts,ord) WHERE b.ts=$5)),'{}'::timestamptz[]) AS attempts ",
            "FROM locked l JOIN unnest($3::text[],$4::bigint[]) AS k(subject,window_micros) ON k.subject=l.subject ",
            "WHERE l.blocked_until IS NULL OR l.blocked_until<=$5), ",
            "emptied AS (DELETE FROM login_attempts d USING kept WHERE d.realm_id=$1 AND d.scope='account' AND d.subject=kept.subject AND cardinality(kept.attempts)=0 RETURNING 1), ",
            "trimmed AS (UPDATE login_attempts u SET attempts=kept.attempts,blocked_until=NULL FROM kept WHERE u.realm_id=$1 AND u.scope='account' AND u.subject=kept.subject AND cardinality(kept.attempts)>0 RETURNING 1), ",
            "cleared AS (DELETE FROM login_attempts c USING locked WHERE c.realm_id=$1 AND c.scope='account' AND c.subject=locked.subject AND locked.subject=ANY($6::text[]) RETURNING 1) ",
            "SELECT count(*) FROM locked",
        ))
        .bind(realm_id.as_uuid())
        .bind(&locked)
        .bind(&released)
        .bind(windows)
        .bind(attempted_at)
        .bind(clear)
        .execute(&self.pool)
        .await
        .map(|_| ())
        .map_err(mapping::storage)
    }
}

fn micros(duration: chrono::Duration) -> Result<i64, AuthError> {
    duration
        .num_microseconds()
        .ok_or_else(AuthError::invalid_input)
}

/// Sorts and deduplicates keys so concurrent transactions lock rows in the
/// same order and cannot deadlock.
fn lock_order<'k, 's>(keys: &'k [AttemptKey<'s>]) -> Vec<&'k AttemptKey<'s>> {
    let mut ordered: Vec<&AttemptKey<'s>> = keys.iter().collect();
    ordered.sort_by(|left, right| left.subject.cmp(right.subject));
    ordered.dedup_by(|left, right| left.subject == right.subject);
    ordered
}

struct AttemptState {
    attempts: Vec<DateTime<Utc>>,
    blocked_until: Option<DateTime<Utc>>,
}

async fn lock_attempt(
    connection: &mut PgConnection,
    realm_id: RealmId,
    subject: &str,
    scope: &str,
) -> Result<AttemptState, AuthError> {
    sqlx::query(
        "INSERT INTO login_attempts(realm_id,subject,scope,attempts) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING",
    )
    .bind(realm_id.as_uuid())
    .bind(subject)
    .bind(scope)
    .bind(Vec::<DateTime<Utc>>::new())
    .execute(&mut *connection)
    .await
    .map_err(mapping::storage)?;
    let row = sqlx::query(
        "SELECT attempts,blocked_until FROM login_attempts WHERE realm_id=$1 AND subject=$2 AND scope=$3 FOR UPDATE",
    )
    .bind(realm_id.as_uuid())
    .bind(subject)
    .bind(scope)
    .fetch_one(&mut *connection)
    .await
    .map_err(mapping::storage)?;
    Ok(AttemptState {
        attempts: row.try_get("attempts").map_err(mapping::storage)?,
        blocked_until: row.try_get("blocked_until").map_err(mapping::storage)?,
    })
}

/// Adds one attempt at `now` to a key. Returns the decision and the new
/// state, or `None` when the key was already blocked and nothing changes.
fn advance(
    state: AttemptState,
    now: DateTime<Utc>,
    policy: LoginAttemptPolicy,
) -> (AttemptDecision, Option<AttemptState>) {
    let AttemptState {
        mut attempts,
        mut blocked_until,
    } = state;
    if let Some(until) = blocked_until {
        if until > now {
            return (AttemptDecision::BlockedUntil(until), None);
        }
        // A progressive key keeps counting across cooldowns.
        if !policy.progressive {
            attempts.clear();
        }
        blocked_until = None;
    }
    let cutoff = now - policy.window;
    attempts.retain(|timestamp| *timestamp >= cutoff);
    attempts.push(now);
    let limit = policy.max_failures as usize;
    let decision = if attempts.len() > limit {
        let until = now + policy.cooldown(attempts.len() - limit);
        blocked_until = Some(until);
        // A progressive key lets this attempt through and makes the next one
        // wait; a fixed lockout refuses the attempt that crosses the limit.
        if policy.progressive {
            AttemptDecision::Allowed
        } else {
            AttemptDecision::BlockedUntil(until)
        }
    } else {
        AttemptDecision::Allowed
    };
    (
        decision,
        Some(AttemptState {
            attempts,
            blocked_until,
        }),
    )
}

async fn apply_attempt(
    connection: &mut PgConnection,
    realm_id: RealmId,
    subject: &str,
    scope: &str,
    now: DateTime<Utc>,
    policy: LoginAttemptPolicy,
    state: AttemptState,
) -> Result<AttemptDecision, AuthError> {
    let (decision, next) = advance(state, now, policy);
    let Some(next) = next else {
        return Ok(decision);
    };
    sqlx::query(
        "UPDATE login_attempts SET attempts=$1,blocked_until=$2 WHERE realm_id=$3 AND subject=$4 AND scope=$5",
    )
    .bind(next.attempts)
    .bind(next.blocked_until)
    .bind(realm_id.as_uuid())
    .bind(subject)
    .bind(scope)
    .execute(connection)
    .await
    .map_err(mapping::storage)?;
    Ok(decision)
}

async fn update_attempt(
    connection: &mut PgConnection,
    realm_id: RealmId,
    subject: &str,
    scope: &str,
    now: DateTime<Utc>,
    policy: LoginAttemptPolicy,
) -> Result<AttemptDecision, AuthError> {
    let state = lock_attempt(&mut *connection, realm_id, subject, scope).await?;
    apply_attempt(connection, realm_id, subject, scope, now, policy, state).await
}

/// Drops the observation made at `attempted_at` unless the key is blocked.
async fn release_attempt(
    connection: &mut PgConnection,
    realm_id: RealmId,
    subject: &str,
    scope: &str,
    attempted_at: DateTime<Utc>,
    policy: LoginAttemptPolicy,
) -> Result<(), AuthError> {
    let row = sqlx::query(
        "SELECT attempts,blocked_until FROM login_attempts WHERE realm_id=$1 AND subject=$2 AND scope=$3 FOR UPDATE",
    )
    .bind(realm_id.as_uuid())
    .bind(subject)
    .bind(scope)
    .fetch_optional(&mut *connection)
    .await
    .map_err(mapping::storage)?;
    let Some(row) = row else {
        return Ok(());
    };
    let blocked_until: Option<DateTime<Utc>> =
        row.try_get("blocked_until").map_err(mapping::storage)?;
    if blocked_until.is_some_and(|until| until > attempted_at) {
        return Ok(());
    }
    let mut attempts: Vec<DateTime<Utc>> = row.try_get("attempts").map_err(mapping::storage)?;
    let cutoff = attempted_at - policy.window;
    attempts.retain(|timestamp| *timestamp >= cutoff);
    if let Some(position) = attempts
        .iter()
        .rposition(|timestamp| timestamp.timestamp_micros() == attempted_at.timestamp_micros())
    {
        attempts.remove(position);
    }
    if attempts.is_empty() {
        sqlx::query("DELETE FROM login_attempts WHERE realm_id=$1 AND subject=$2 AND scope=$3")
            .bind(realm_id.as_uuid())
            .bind(subject)
            .bind(scope)
            .execute(connection)
            .await
            .map(|_| ())
            .map_err(mapping::storage)?;
        return Ok(());
    }
    sqlx::query(
        "UPDATE login_attempts SET attempts=$1,blocked_until=NULL WHERE realm_id=$2 AND subject=$3 AND scope=$4",
    )
    .bind(attempts)
    .bind(realm_id.as_uuid())
    .bind(subject)
    .bind(scope)
    .execute(connection)
    .await
    .map(|_| ())
    .map_err(mapping::storage)
}
