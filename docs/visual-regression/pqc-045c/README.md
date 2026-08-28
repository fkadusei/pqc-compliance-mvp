# PQC-045C visual reference set

These images retain the reviewed deterministic Storybook render for the focused dashboard styling slice. They are presentation evidence only. They contain synthetic fixtures, do not prove an authenticated production browser path, and do not replace the supported-browser, WCAG, session-security, or pixel-diff harness planned under `PQC-049A`.

## Capture boundary

- Renderer: Google Chrome `151.0.7922.174`, headless, macOS
- Source: the built Storybook iframe with telemetry disabled
- Data: deterministic synthetic fixtures only
- Desktop viewport: `1440 × 1200`
- Compact breakpoint viewport: `520 × 900`
- Review: hierarchy, clipping, table density, theme consistency, explicit status text/symbols, and responsive navigation

## Retained views

| File | Story | SHA-256 |
|---|---|---|
| `dark-portfolio-1440x1200.png` | Dark Portfolio | `db8aab96fb398df13066cc7f161a66a4fde7f6bfbaca1b117098b76e1d364131` |
| `light-portfolio-1440x1200.png` | Light Portfolio | `205771d3e25b7b4a1c106c67e8ce5fcc8ca5a1eee476a7ec25f4ab65c723fdea` |
| `high-contrast-portfolio-1440x1200.png` | High Contrast Portfolio | `4dcc02b2b9c881039c84e34a8c09ddfb0bc14cd57b86aa8b0ea0cc890ed6d34a` |
| `asset-algorithm-detail-1440x1200.png` | Asset Algorithm Detail | `be1a57f6ae6edea88a2afe7b55cce1ecccafdd756142c9b693729594157d04f0` |
| `dark-portfolio-compact-520x900.png` | Dark Portfolio | `00859264cda5c83f5ace50ceea8c02a7736746ca497547ca4df178bd14eaf160` |

The first attempted `390 × 844` command-line capture was not retained because this local Chrome launch clamped its layout viewport wider than the screenshot surface. Exact phone emulation must use the forthcoming controlled Playwright device context rather than treating a cropped bitmap as valid responsive evidence.
