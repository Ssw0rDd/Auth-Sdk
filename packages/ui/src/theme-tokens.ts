// Types only: this entry (`@sdk-auth/ui/theme-tokens`) emits no JavaScript, so
// importing it costs nothing in a bundle. It names the custom properties
// `theme.css` defines, so a host that rebrands gets them checked and completed.

/** Every `--ska-*` custom property the components read. `theme.css` defines them for the forge preset and for `data-theme`. */
export type SdkAuthThemeToken =
  // Surfaces, dark to light.
  | '--ska-void'
  | '--ska-void-lift'
  | '--ska-iron'
  | '--ska-steel'
  | '--ska-coal'
  // Accents and text.
  | '--ska-ember'
  | '--ska-flare'
  | '--ska-bone'
  | '--ska-ash'
  | '--ska-mist'
  // State colours.
  | '--ska-success'
  | '--ska-danger'
  // Form-control borders and the text on `--ska-ember` fills.
  | '--ska-control'
  | '--ska-on-ember'
  // Lines and glow, derived from the accents with `color-mix`.
  | '--ska-line'
  | '--ska-line-strong'
  | '--ska-glow'
  // `light` or `dark`: what a `[data-theme]` scope tells the components.
  | '--ska-scheme'
  // Shape, type and motion.
  | '--ska-radius'
  | '--ska-radius-sm'
  | '--ska-font-display'
  | '--ska-font-body'
  | '--ska-font-data'
  | '--ska-ease-out'
  | '--ska-ease-soft'

/**
 * Overrides for the tokens, as CSS values. Apply them on the element that has
 * `class="ska-forge"` or `data-ska-theme="forge"`:
 *
 * ```ts
 * const brand: SdkAuthThemeOverrides = { '--ska-ember': '#0a7cff', '--ska-radius': '0.5rem' }
 * for (const [name, value] of Object.entries(brand)) element.style.setProperty(name, value)
 * ```
 */
export type SdkAuthThemeOverrides = { [Token in SdkAuthThemeToken]?: string }
