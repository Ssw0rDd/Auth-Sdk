import { css } from 'lit'

// The palette of every component, in one place. Each component reads the
// private `--_*` names. Each one is `light-dark(light, dark)` under the
// element's `color-scheme`, behind the host's own `--ska-*` token, which
// always wins. The scheme is, in order:
//
// 1. `data-theme="light|dark"` on the element itself;
// 2. `--ska-scheme` (`light` or `dark`), which `theme.css` sets for every
//    `[data-theme]` scope, so an ancestor can force it;
// 3. the system preference (`light dark`).
//
// Keep the values in step with the table in the README.
export const themeScheme = css`
  :host {
    --_void: var(--ska-void, light-dark(#f7f4ee, #050608));
    --_void-lift: var(--ska-void-lift, light-dark(#ffffff, #0b0d11));
    --_iron: var(--ska-iron, light-dark(#efeae1, #12151b));
    --_steel: var(--ska-steel, light-dark(#e2dcd0, #1c212b));
    --_ember: var(--ska-ember, light-dark(#c4172c, #f23a4a));
    --_flare: var(--ska-flare, light-dark(#a8102a, #ff6a5c));
    --_bone: var(--ska-bone, light-dark(#15171c, #f3efe8));
    --_ash: var(--ska-ash, light-dark(#565d69, #8b929e));
    --_mist: var(--ska-mist, light-dark(#3a404a, #b6bcc6));
    --_danger: var(--ska-danger, light-dark(#a8101f, #ff7a83));
    --_control: var(--ska-control, light-dark(#767b85, #6d7480));
    --_on-ember: var(--ska-on-ember, light-dark(#ffffff, #140406));
    color-scheme: var(--ska-scheme, light dark);
  }

  :host([data-theme='light']) {
    color-scheme: light;
  }

  :host([data-theme='dark']) {
    color-scheme: dark;
  }
`
