# Planned Security Lab Test Plan (Defensive) — Own Development Boards

**Status: PLAN ONLY. No lab tests have been run and no experimental results exist.**
Author attribution: Sasha Toth reference architecture.

Scope: assess, on development boards owned by the project, whether the defensive controls behave as designed. This plan describes goals, setups and pass/fail criteria at a high level. It deliberately does not contain extraction, glitching or fault-injection procedures.

## Boards (planned)
- NXP LPC55S69 development board (SRAM PUF, secure boot, debug authentication).
- ATECC608B breakout or evaluation board (secure element, monotonic counters).
- UWB development kit (for later distance-bounding timing characterisation).
- Later: the Phase-1 bench board, once reviewed and fabricated.

## Test areas

| ID | Area | Goal | High-level method | Pass criterion (planned) |
|---|---|---|---|---|
| L1 | Secure boot | Confirm only correctly signed images start | Provision secure boot on a dev board; boot a correctly signed image and an image with a modified byte or wrong signature | Signed image boots; modified or wrongly signed image is refused |
| L2 | Debug lockdown | Confirm debug access follows policy | Configure debug authentication/disable states; attempt a normal debugger connection | Debugger cannot access a locked device without the authorised authentication flow |
| L3 | ISP restriction | Confirm ROM ISP cannot bypass policy | Check ISP entry behaviour after configuration | ISP entry follows the configured policy |
| L4 | Tamper response | Confirm fail-closed behaviour | Open the lid switch / interrupt the mesh loop while a session is active | Volatile secrets wiped, forwarding/release refused, event logged |
| L5 | Anti-rollback | Confirm older versions are refused | Load an older, validly signed image/model after raising the counter floor | Older version refused; current version accepted |
| L6 | PUF reconstruction stability | Measure reconstruction success across temperature | Use a temperature chamber or controlled environment from −40 °C to +85 °C; count reconstruction failures over repeated power cycles | Report measured failure rate; compare with design target (no claim until measured) |
| L7 | PUF quality | Characterise bias and uniqueness | Collect start-up patterns from several devices; compute standard statistics | Report measured statistics only |
| L8 | Side-channel resistance (high level) | Check for obvious data-dependent leakage in crypto operations | Use a lab with suitable equipment, or an accredited evaluation lab, to compare power/EM traces statistically between fixed and random inputs (e.g. TVLA-style leakage assessment) | No statistically significant leakage detected at the chosen sample size; otherwise redesign |
| L9 | Fault resistance (high level) | Check that faults do not cause acceptance of invalid data | Have a qualified lab evaluate fault behaviour against defined pass/fail criteria | Invalid inputs never accepted; faults lead to safe failure |
| L10 | UWB timing | Characterise processing delay and jitter | Measure round-trip timing on UWB dev kits at known distances | Report measured timing; decide whether a 1.5 m bound is realistic |

## Rules
- Tests L8 and L9 should be performed or supervised by people experienced in side-channel and fault evaluation, ideally an accredited lab.
- Record raw data, firmware versions, board revisions and dates. Do not report results that were not measured.
- Nothing in this plan authorises testing devices the project does not own.
