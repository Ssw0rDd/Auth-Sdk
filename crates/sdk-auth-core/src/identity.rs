//! Single decision point for mapping identity facts to a login outcome.
//!
//! Stores answer *what exists*; this module answers *what may happen*. It has
//! no I/O, so the policy table can be checked exhaustively in unit tests and
//! shared by every mechanism that resolves an account from external facts.

use sdk_auth_types::UserId;

use crate::federation::EmailEvidenceGrade;

/// Facts a mechanism established before asking what to do with them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdentityFacts {
    /// User already bound to the durable external subject, when any.
    pub subject_owner: Option<UserId>,
    /// Trust grade of the presented email, when an email was presented.
    pub email_evidence: Option<EmailEvidenceGrade>,
    /// Existing user whose normalized email matches, when the email was trusted enough to look up.
    pub email_owner: Option<UserId>,
}

/// Policy that may differ per realm or mechanism.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdentityPolicy {
    /// Whether an authoritative email may create a user on first contact.
    pub allow_registration: bool,
}

/// What the caller is allowed to do next. Nothing here creates state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IdentityResolution {
    /// The durable subject already belongs to this user. Authenticate it.
    ExistingIdentity(UserId),
    /// An existing account matched by email. The user must prove control before linking.
    ProofRequired(UserId),
    /// No account matched and the email is authoritative. Registration may proceed.
    RegistrationAllowed,
    /// The email is absent or not trusted enough, or registration is disabled.
    /// The caller must collect and verify an address locally.
    CompleteProfile,
}

/// Pure resolver shared by federation and email OTP.
/// Password registration does not call it: a typed address is only a hint, and a hint must not create an account, while local signup still must.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdentityResolver {
    policy: IdentityPolicy,
}

impl IdentityResolver {
    /// Builds a resolver for one policy.
    #[must_use]
    pub const fn new(policy: IdentityPolicy) -> Self {
        Self { policy }
    }

    /// Returns whether the presented email is strong enough to look up or create an account.
    #[must_use]
    pub fn email_is_usable(&self, evidence: Option<EmailEvidenceGrade>) -> bool {
        evidence.is_some_and(EmailEvidenceGrade::permits_registration)
    }

    /// Decides the next step. A known subject always wins; email never links on its own.
    #[must_use]
    pub fn resolve(&self, facts: IdentityFacts) -> IdentityResolution {
        if let Some(user_id) = facts.subject_owner {
            return IdentityResolution::ExistingIdentity(user_id);
        }
        if !self.email_is_usable(facts.email_evidence) {
            return IdentityResolution::CompleteProfile;
        }
        if let Some(user_id) = facts.email_owner {
            return IdentityResolution::ProofRequired(user_id);
        }
        if self.policy.allow_registration {
            IdentityResolution::RegistrationAllowed
        } else {
            IdentityResolution::CompleteProfile
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWNER: UserId = UserId::from_uuid(uuid::Uuid::from_u128(0x1111));
    const OTHER: UserId = UserId::from_uuid(uuid::Uuid::from_u128(0x2222));

    fn resolver(allow_registration: bool) -> IdentityResolver {
        IdentityResolver::new(IdentityPolicy { allow_registration })
    }

    #[test]
    fn a_known_subject_authenticates_regardless_of_email() {
        for evidence in [
            None,
            Some(EmailEvidenceGrade::Hint),
            Some(EmailEvidenceGrade::ProviderVerified),
            Some(EmailEvidenceGrade::Authoritative),
        ] {
            let resolution = resolver(false).resolve(IdentityFacts {
                subject_owner: Some(OWNER),
                email_evidence: evidence,
                email_owner: Some(OTHER),
            });
            assert_eq!(resolution, IdentityResolution::ExistingIdentity(OWNER));
        }
    }

    #[test]
    fn weak_email_never_links_or_registers() {
        for evidence in [
            None,
            Some(EmailEvidenceGrade::Hint),
            Some(EmailEvidenceGrade::ProviderVerified),
        ] {
            for allow in [true, false] {
                let resolution = resolver(allow).resolve(IdentityFacts {
                    subject_owner: None,
                    email_evidence: evidence,
                    email_owner: Some(OWNER),
                });
                assert_eq!(resolution, IdentityResolution::CompleteProfile);
            }
        }
    }

    #[test]
    fn authoritative_email_of_an_existing_account_requires_proof() {
        for allow in [true, false] {
            let resolution = resolver(allow).resolve(IdentityFacts {
                subject_owner: None,
                email_evidence: Some(EmailEvidenceGrade::Authoritative),
                email_owner: Some(OWNER),
            });
            assert_eq!(resolution, IdentityResolution::ProofRequired(OWNER));
        }
    }

    #[test]
    fn registration_follows_policy_only_for_authoritative_email() {
        let facts = IdentityFacts {
            subject_owner: None,
            email_evidence: Some(EmailEvidenceGrade::Authoritative),
            email_owner: None,
        };
        assert_eq!(
            resolver(true).resolve(facts),
            IdentityResolution::RegistrationAllowed
        );
        assert_eq!(
            resolver(false).resolve(facts),
            IdentityResolution::CompleteProfile
        );
    }
}
