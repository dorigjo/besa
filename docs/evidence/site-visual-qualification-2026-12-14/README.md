# BESA Website Visual Review

Captured locally on 2026-12-14 with Mozilla Firefox 162.0 against the un-deployed static site. PNG IHDR dimensions were checked after capture. The viewport set covers desktop, tablet, and narrow mobile; the full-page brand image shows all four lockups and the submark specimen rail.

| Route | Desktop / tablet | Mobile |
| --- | --- | --- |
| Home | `home-1920x1080.png`, `home-1440x900.png`, `home-1024x768.png`, `home-768x1024.png` | `home-390x844.png`, `home-320x568.png` |
| Solutions | `solutions-desktop.png` | `solutions-mobile.png` |
| Pricing | `pricing-desktop.png` | `pricing-mobile.png` |
| Protocol | `protocol-desktop.png` | `protocol-mobile.png` |
| Security | `security-desktop.png` | `security-mobile.png` |
| ROOT / EUDR profile | `root-desktop.png` | `root-mobile.png` |
| Brand system | `brand-desktop.png`, `brand-final-1440x2600.png` (full page) | `brand-mobile.png` (first viewport) |

The home and route captures are viewport screenshots. The full-page brand capture is 1440 px wide and includes the actual 16, 24, 32, 48, 64, 128, 256, and 512 px mark specimens. The mobile brand capture shows the responsive lockup layout; the oversized specimen rail is keyboard-focusable and horizontally scrollable. Screenshots are internal visual-review evidence, not proof of accessibility certification, external adoption, or legal clearance.

## Review Notes

- The homepage explains the receiver-side boundary, then shows one synthetic action contract and the distinct allow/deny outcomes.
- The mobile homepage keeps all five navigation links available and wraps the title and action contract without horizontal page overflow.
- The solutions and pricing pages distinguish the reusable protocol from profile-specific evidence and optional paid services. Proposed prices remain founder-locked and unavailable for purchase.
- The brand page uses the existing Forest, Canopy, and Sage identity, with light/dark lockups and responsive layout. Original logo files remain untouched.
- The full-page brand capture exposed a scaling defect in the size rail. Each specimen is now explicitly rendered at its labeled pixel width; the static site test guards all eight dimensions and keyboard focusability.

The source is available at the same local preview route when the existing development server is running: `http://127.0.0.1:8881/`.
