#!/usr/bin/env python3
"""Build the short PDF report from actual saved results."""
import html
import json
import os
import re

from weasyprint import HTML

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
demo = json.load(open(os.path.join(ROOT, "results", "scenario_results.json")))
ut = open(os.path.join(ROOT, "results", "unittest_results.txt")).read()
m = re.search(r"Ran (\d+) tests", ut)
ran = int(m.group(1))
passed = ran - len(re.findall(r"\.\.\. (FAIL|ERROR)", ut))
ok = "OK" in ut.strip().splitlines()[-1]

groups = [
    ("PUF enrollment and reconstruction", "PUFTests"),
    ("Authentication, privacy, replay, distance, revocation, resync", "AuthenticationTests"),
    ("Distance-bounding parameters", "DistanceBoundingUnitTests"),
    ("SKU 2 OSDP bridge", "OSDPBridgeTests"),
    ("SKU 8 local-AI release gate", "AirGapGateTests"),
]
counts = {}
for line in ut.splitlines():
    mm = re.search(r"\((?:\w+\.)?(\w+)\.(\w+)\) \.\.\. (\w+)", line)
    if mm:
        counts.setdefault(mm.group(1), []).append(mm.group(3))

rows = "".join(
    f"<tr><td>{html.escape(s['scenario'])}</td><td>{s['expected']}</td><td>{s['actual']}</td>"
    f"<td>{html.escape(s['detail'])}</td><td>{'Yes' if s['as_expected'] else 'No'}</td></tr>"
    for s in demo["scenarios"]
)
grp = "".join(
    f"<tr><td>{html.escape(label)}</td><td>{len(counts.get(cls, []))}</td><td>{sum(1 for x in counts.get(cls, []) if x == 'ok')}</td></tr>"
    for label, cls in groups
)

doc = f"""<!doctype html><html><head><meta charset="utf-8"><style>
@page {{ size: Letter; margin: 16mm 15mm 18mm 15mm;
  @bottom-center {{ content: "SIMULATION ONLY - not hardware validation  |  Page " counter(page) " of " counter(pages); font-size: 8pt; color: #666; }} }}
body {{ font-family: 'DejaVu Sans', sans-serif; font-size: 9.6pt; line-height: 1.38; color: #1d1d1d; }}
h1 {{ font-size: 18pt; margin: 0 0 2px 0; }}
h2 {{ font-size: 12.5pt; margin: 14px 0 4px 0; border-bottom: 1px solid #bbb; padding-bottom: 2px; }}
.sub {{ color: #444; margin-bottom: 8px; }}
.banner {{ background: #fff4d6; border: 1.5px solid #d39b00; padding: 6px 9px; font-weight: bold; margin: 8px 0; }}
table {{ border-collapse: collapse; width: 100%; margin: 4px 0 6px 0; table-layout: fixed; }}
th, td {{ overflow-wrap: anywhere; word-break: break-word; }}
th, td {{ border: 1px solid #c8c8c8; padding: 3px 5px; vertical-align: top; font-size: 8.6pt; }}
th {{ background: #eef1f5; text-align: left; }}
tr {{ break-inside: avoid; page-break-inside: avoid; }}
thead {{ display: table-header-group; }}
thead tr {{ break-after: avoid; page-break-after: avoid; }}
table.scenarios {{ break-inside: auto; }}
table.keep {{ break-inside: avoid; page-break-inside: avoid; }}
h2 {{ break-after: avoid; page-break-after: avoid; }}
.small {{ font-size: 8.6pt; color: #444; }}
ul {{ margin: 3px 0 6px 18px; padding: 0; }}
li {{ margin-bottom: 2px; }}
</style></head><body>
<h1>Phase-1 Prototype Report</h1>
<div class="sub">Sasha Toth reference architecture &middot; SKU 7 LocalCore, SKU 2 GovWorker / OSDP bridge, SKU 8 AirGap Node Attestor &middot; 26 December 2026</div>
<div class="banner">SIMULATION ONLY. The software models protocol logic on a computer. The hardware design is an unbuilt draft. No hardware has been built, measured or validated.</div>

<p><b>Open invention.</b> This work is shared to advance secure technology: a clear, testable design that engineers and researchers can study, test, criticise and improve.</p>
<h2>1. What was built</h2>
<p>A fully local Python simulation of the Phase-1 products described in Chapters 1 and 3 and Appendix A of <i>The Future of Technology</i>, plus a repository package with an unbuilt but routed KiCad bench-board design, defensive firmware compiled for a Cortex-M33 link check, and a planned lab test plan.</p>
<ul>
<li><b>Noisy PUF and key reconstruction.</b> A simulated silicon response with adjustable bias and noise; von Neumann debiasing, then a code-offset fuzzy extractor (repetition-31 code) and HKDF-SHA-256 derive the key only when needed. The key is not stored on the credential.</li>
<li><b>Signed enrollment record.</b> An independent enrollment authority signs the helper data and record fields with ECDSA P-256. The credential checks that signature against the authority's public key <i>before</i> decoding.</li>
<li><b>Mutual authentication</b> with fresh nonces on both sides, <b>simulated distance bounding</b> (64 rounds, 1.5 m target, allows up to 2 bit errors), <b>rotating privacy identifiers</b>, and <b>resynchronisation</b> after interrupted taps.</li>
<li><b>Revocation</b> and a simulated <b>access decision</b>. The SKU 2 bridge models an OSDP Secure Channel to a panel and forwards credential bits only on grant (fail closed).</li>
<li><b>SKU 8 local-AI release gate.</b> Checks platform measurements against a quorum-signed policy, verifies a signed model manifest over a Merkle root of the weights, rejects rollback and revoked models, and requires a SKU 7 token with PIN and proximity. Releases are logged in signed, hash-chained receipts. No cloud or network is used.</li>
</ul>

<h2>2. Actual test results (simulation)</h2>
<p><b>Automated suite:</b> {ran} tests run, {passed} passed, {"0 failures" if ok else "failures present"}.</p>
<table><thead><tr><th>Test group</th><th>Tests</th><th>Passed</th></tr></thead><tbody>{grp}</tbody></table>
<p style="break-before: page; page-break-before: always;"><b>End-to-end demo scenarios:</b> {sum(1 for s in demo['scenarios'] if s['as_expected'])} of {len(demo['scenarios'])} behaved as expected. Attestation receipt chain valid: {"yes" if demo['attestation_receipt_chain_valid'] else "no"}.</p>
<table class="scenarios"><colgroup><col style="width:26%"><col style="width:12%"><col style="width:12%"><col style="width:38%"><col style="width:12%"></colgroup><thead><tr><th>Scenario</th><th>Expected</th><th>Result</th><th>Detail</th><th>Match</th></tr></thead><tbody>{rows}</tbody></table>
<p class="small">Two defects were found and fixed during testing: the SKU 7 PIN check accepted any non-empty PIN, and one distance-bounding test did not assert anything.</p>

<h2>3. Hardware design (unbuilt)</h2>
<p>A KiCad 9 bench-board design for the reader/attestor side: LPC55S69 MCU (SRAM PUF, ROM secure boot), ATECC608B secure element, ST25R3911B NFC reader front end, Qorvo DWM3000 UWB module, RS-485 for OSDP, lid-switch and mesh-loop tamper inputs, SWD debug header. The schematic PDF and BOM are included. The PCB is <b>routed</b> and remains unbuilt.</p>
<ul>
<li>KiCad ERC: 0 errors, 0 warnings.</li>
<li>KiCad DRC after routing: 0 violations, 0 unconnected pads.</li>
<li>Pinouts checked: LPC55S69, ATECC608B, ST25R3911B, AP2112K, USBLC6-2SC6 and MAX3485. UWB module selected: Qorvo DWM3000. NFC loop and matching are calculated starting points, not measurements.</li>
<li>Open: antenna tuning on a network analyzer, stack-up, EMC, fabrication and RF measurement.</li>
</ul>

<h2>4. Simulated tests vs hardware tests</h2>
<table class="keep"><thead><tr><th>Area</th><th>Simulated now</th><th>Hardware test still needed</th></tr></thead><tbody>
<tr><td>PUF</td><td>Synthetic noise; reconstruction and tamper rejection</td><td>Real SRAM PUF stability over −40 °C to +85 °C, bias, aging, entropy after leakage</td></tr>
<tr><td>Distance bounding</td><td>Arithmetic timing model, 1.5 m target</td><td>UWB round-trip timing, processing delay and jitter on real radios</td></tr>
<tr><td>OSDP bridge</td><td>Secure Channel model, fail closed</td><td>Interoperability with real panels; conformance to SIA OSDP v2.2</td></tr>
<tr><td>SKU 8 gate</td><td>Signature, measurement, rollback and revocation logic</td><td>Measured boot integration with TPM/secure element, secure storage</td></tr>
<tr><td>Physical security</td><td>Not simulated</td><td>Tamper response, debug lockdown, side-channel and fault evaluation</td></tr>
</tbody></table>

<h2>5. Phased engineering plan</h2>
<table><tr><th>Phase</th><th>Work</th><th>Status</th></tr>
<tr><td>A. Simulation</td><td>Protocol logic and automated tests</td><td>Done (this report)</td></tr>
<tr><td>B. Review and dev boards</td><td>Engineer review of schematic; resolve NFC matching, UWB pinout, signature algorithms, OSDP conformance; bring up LPC55S69 and ATECC608B dev boards; secure boot, debug and tamper checks</td><td>Not started</td></tr>
<tr><td>C. Bench board</td><td>PCB routed and NFC matching drafted as calculated values. Fabricate small batch, bind firmware drivers, measure PUF across temperature</td><td>Design drafted; not fabricated</td></tr>
<tr><td>D. RF and security evaluation</td><td>UWB timing characterisation; side-channel and fault evaluation by experienced evaluators; OSDP panel tests</td><td>Not started</td></tr>
<tr><td>E. Pilot</td><td>Controlled pilot site; certification planning</td><td>Not started</td></tr>
</table>

<h2>6. Junior engineer vs senior specialist</h2>
<table><tr><th>Junior engineer, under supervision</th><th>Senior specialist needed</th></tr>
<tr><td>Running and extending the simulation and tests; documentation, BOM and test logs; dev-board bring-up and scripted checks; schematic cleanup and footprint checks with review; supervised PCB routing of digital/power sections; collecting PUF measurement data.</td><td>Final schematic and RF layout sign-off; NFC antenna matching; UWB distance-bounding timing design; cryptographic protocol review; PUF entropy and leakage analysis; side-channel and fault evaluation; secure provisioning and certification; OSDP conformance and panel integration.</td></tr>
</table>
<p>The full system is not a junior-engineer project, but junior engineers can handle useful supervised pieces.</p>

<h2>7. Limitations</h2>
<ul>
<li>The PUF is synthetic. Helper-data leakage is documented, and von Neumann debiasing reduces bias leakage in the independent-bit model. Real SRAM correlation is not modelled.</li>
<li>Distance-bounding timing is calculated, not measured. 1.5 m remains a proposed target.</li>
<li>The OSDP model is simplified and not conformance tested.</li>
<li>Application signatures are ECDSA P-256, matching ATECC608B. LPC55S69 ROM secure boot remains RSA, as a separate boot-time check.</li>
<li>No formal security proof; no third-party review.</li>
</ul>
<p><b>Suggested next step:</b> have an experienced hardware/security engineer review the bench-board schematic and open items, then bring up LPC55S69 and ATECC608B development boards for the planned secure-boot, debug and tamper checks.</p>
</body></html>"""

out = os.path.join(ROOT, "report", "Phase-1-Prototype-Report-Sasha-Toth.pdf")
HTML(string=doc).write_pdf(out)
print(out, ran, passed)
