#!/usr/bin/env python3
"""Write the bill of materials for the UNBUILT Phase-1 bench board."""
import csv
import json
import os
from collections import OrderedDict

HERE = os.path.dirname(os.path.abspath(__file__))
data = json.load(open(os.path.join(HERE, "phase1_bench_board", "design_data.json")))

INFO = {
    "U1": ("NXP", "LPC55S69JBD64", "Verified: LPC55S6x datasheet Rev 2.4 - HTQFP64 pinout (Table 3), SRAM PUF, secure boot, 1.8-3.6 V"),
    "U2": ("Microchip", "ATECC608B-MAHDA", "Verified: ATECC608B summary DS40002239B - 8-pad UDFN, I2C pins 5/6, VCC 8, GND 4, 2.0-5.5 V"),
    "U3": ("STMicroelectronics", "ST25R3911B-AQWT", "NOT verified against ST datasheet in this pass; KiCad library symbol/footprint used"),
    "U4": ("Diodes Inc.", "AP2112K-3.3TRG1", "Not verified against datasheet in this pass"),
    "U5": ("Analog Devices / Maxim", "MAX3485ESA+", "Not verified against datasheet in this pass"),
    "D1": ("STMicroelectronics", "USBLC6-2SC6", "Not verified against datasheet in this pass"),
    "J5": ("Qorvo", "DWM3000 module (on header)", "Module pinout NOT verified; header is a placeholder"),
    "J1": ("HRO", "TYPE-C-31-M-12", "Footprint from KiCad library; part not verified"),
    "Y1": ("Generic", "27.12 MHz crystal", "Load capacitance and crystal choice TBD"),
    "L1": ("Generic", "4.7 uH inductor", "Value from LPC55S6x datasheet Fig. 5 (internal DC-DC)"),
}
rows = OrderedDict()
for c in data["components"]:
    key = (c["value"], c["fp"])
    rows.setdefault(key, []).append(c["ref"])

out = os.path.join(HERE, "BOM_phase1_bench_board_UNBUILT.csv")
with open(out, "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["Item", "Qty", "References", "Value / description", "Manufacturer", "MPN (suggested)", "Footprint", "Block", "Verification status", "Design status"])
    for i, ((val, fp), refs) in enumerate(rows.items(), start=1):
        refs_sorted = sorted(refs, key=lambda r: (r[0], int("".join(ch for ch in r if ch.isdigit()) or 0)))
        first = refs_sorted[0]
        mfr, mpn, status = INFO.get(first, ("Generic", "", "Passive/connector; value is a design placeholder"))
        if first.startswith(("R", "C")) and first not in INFO:
            status = "Passive; value is a design placeholder pending tolerance/derating review"
        group = next(c["group"] for c in data["components"] if c["ref"] == first)
        w.writerow([i, len(refs), " ".join(refs_sorted), val, mfr, mpn, fp, group, status, "UNBUILT - not purchased, not fabricated"])
print(out)
