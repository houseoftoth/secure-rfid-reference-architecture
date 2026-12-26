#!/usr/bin/env python3
"""Generate the UNBUILT Phase-1 bench-board KiCad project (schematic + placed PCB).

The schematic is label-connected: every pin gets a short wire stub ending in a
global label (or a no-connect flag). This is electrically complete for ERC and
netlist export, but it is not a hand-drawn, visually routed schematic.
"""
import glob
import json
import os
import re
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
SYMDIR = "/usr/share/kicad/symbols"
NS = uuid.UUID("5a5a7a70-0000-4000-8000-000000000001")


def uid(*parts):
    return str(uuid.uuid5(NS, "|".join(map(str, parts))))


def libtext(lib):
    p = os.path.join(SYMDIR, lib)
    if os.path.isdir(p):
        return "\n".join(open(f).read() for f in sorted(glob.glob(p + "/*.kicad_sym")))
    if os.path.isfile(p):
        return open(p).read()
    p2 = p + ".kicad_sym"
    if os.path.isdir(p2):
        return "\n".join(open(f).read() for f in sorted(glob.glob(p2 + "/*.kicad_sym")))
    return open(p2).read()


def block_from(text, name):
    i = text.index('(symbol "' + name + '"')
    depth = 0
    for j in range(i, len(text)):
        if text[j] == "(":
            depth += 1
        elif text[j] == ")":
            depth -= 1
            if depth == 0:
                return text[i : j + 1]
    raise ValueError(name)


def load_symbol(lib, name):
    text = libtext(lib)
    b = block_from(text, name)
    m = re.search(r'\(extends "([^"]+)"', b)
    if not m:
        return b
    parent = m.group(1)
    pb = block_from(text, parent)
    pb = pb.replace('(symbol "' + parent + '"', '(symbol "' + name + '"', 1)
    pb = pb.replace('(symbol "' + parent + "_", '(symbol "' + name + "_")
    for prop in ("Value", "Footprint", "Datasheet", "Description", "ki_keywords", "ki_fp_filters"):
        cm = re.search(r'\(property "' + prop + r'" "((?:[^"\\]|\\.)*)"', b)
        if cm:
            pb = re.sub(r'(\(property "' + prop + r'" ")(?:[^"\\]|\\.)*(")', lambda mm: mm.group(1) + cm.group(1) + mm.group(2), pb, count=1)
    return pb


def pins_of(symtext):
    pins = []
    for m in re.finditer(r'\(pin (\w+) \w+\s*\(at ([-\d.]+) ([-\d.]+) (\d+)\)(.*?)\(name "([^"]*)".*?\(number "([^"]+)"', symtext, re.S):
        pins.append({
            "type": m.group(1),
            "x": float(m.group(2)),
            "y": float(m.group(3)),
            "angle": int(m.group(4)) % 360,
            "name": m.group(6),
            "number": m.group(7),
        })
    return pins


LPC_PINS = {
    1: ("PIO0_7", "bidirectional"), 2: ("PIO0_1", "bidirectional"), 3: ("PIO0_17", "bidirectional"),
    4: ("PIO1_0", "bidirectional"), 5: ("PIO0_12/SWDIO", "bidirectional"), 6: ("PIO0_11/SWCLK", "bidirectional"),
    7: ("PIO0_16", "bidirectional"), 8: ("VDD", "power_in"), 9: ("VDDA", "power_in"), 10: ("VREFP", "power_in"),
    11: ("VSSA", "power_in"), 12: ("PIO0_23", "bidirectional"), 13: ("PIO0_10", "bidirectional"),
    14: ("PIO0_15", "bidirectional"), 15: ("PIO0_31", "bidirectional"), 16: ("VDD", "power_in"),
    17: ("PIO0_8", "bidirectional"), 18: ("PIO0_27", "bidirectional"), 19: ("XTAL32M_N", "passive"),
    20: ("XTAL32M_P", "passive"), 21: ("RESETN", "input"), 22: ("USB1_VSS", "power_in"),
    23: ("USB1_DP", "bidirectional"), 24: ("USB1_DM", "bidirectional"), 25: ("USB1_VBUS", "passive"),
    26: ("USB1_VSS", "power_in"), 27: ("USB1_3V3", "power_in"), 28: ("VDD_PMU", "power_in"),
    29: ("FB", "passive"), 30: ("VSS_DCDC", "power_in"), 31: ("LX", "passive"), 32: ("VBAT_DCDC", "power_in"),
    33: ("VBAT_PMU", "power_in"), 34: ("XTAL32K_P", "passive"), 35: ("XTAL32K_N", "passive"),
    36: ("PIO0_0", "bidirectional"), 37: ("PIO0_9", "bidirectional"), 38: ("PIO0_18", "bidirectional"),
    39: ("PIO1_1", "bidirectional"), 40: ("PIO0_26", "bidirectional"), 41: ("PIO1_2", "bidirectional"),
    42: ("PIO1_3", "bidirectional"), 43: ("VDD", "power_in"), 44: ("PIO0_28", "bidirectional"),
    45: ("PIO0_24", "bidirectional"), 46: ("PIO0_13", "bidirectional"), 47: ("PIO0_14", "bidirectional"),
    48: ("PIO0_20", "bidirectional"), 49: ("PIO0_21", "bidirectional"), 50: ("PIO0_22", "bidirectional"),
    51: ("PIO0_25", "bidirectional"), 52: ("PIO0_2", "bidirectional"), 53: ("PIO0_3", "bidirectional"),
    54: ("VDD", "power_in"), 55: ("PIO0_4", "bidirectional"), 56: ("PIO0_5/ISP", "bidirectional"),
    57: ("PIO0_6", "bidirectional"), 58: ("PIO0_19", "bidirectional"), 59: ("PIO0_29", "bidirectional"),
    60: ("PIO0_30", "bidirectional"), 61: ("USB0_3V3", "power_in"), 62: ("USB0_DP", "bidirectional"),
    63: ("USB0_DM", "bidirectional"), 64: ("USB0_VSS", "power_in"), 65: ("VSS_EP", "power_in"),
}


def lpc_symbol():
    left = list(range(1, 33))
    right = list(range(64, 32, -1))
    top = 40.64
    L = []
    L.append('(symbol "Phase1:LPC55S69JBD64"')
    L.append('\t(pin_names (offset 1.016))')
    L.append('\t(exclude_from_sim no)(in_bom yes)(on_board yes)')
    props = [
        ("Reference", "U", -22.86, top + 5.08, False),
        ("Value", "LPC55S69JBD64", 0, top + 2.54, False),
        ("Footprint", "Package_QFP:HTQFP-64-1EP_10x10mm_P0.5mm_EP8x8mm", 0, 0, True),
        ("Datasheet", "https://www.nxp.com/docs/en/data-sheet/LPC55S6x.pdf", 0, 0, True),
        ("Description", "NXP LPC55S69 Cortex-M33 MCU HTQFP64 with SRAM PUF, TrustZone and secure boot (pinout from LPC55S6x datasheet Rev 2.4 Table 3)", 0, 0, True),
    ]
    for n, v, x, y, hide in props:
        L.append(f'\t(property "{n}" "{v}" (at {x} {y} 0) (effects (font (size 1.27 1.27)){" (hide yes)" if hide else ""}))')
    L.append('\t(symbol "LPC55S69JBD64_0_1"')
    L.append(f'\t\t(rectangle (start -22.86 {top}) (end 22.86 {-top - 2.54}) (stroke (width 0.254) (type default)) (fill (type background)))')
    L.append('\t)')
    L.append('\t(symbol "LPC55S69JBD64_1_1"')
    for i, num in enumerate(left):
        y = top - 2.54 - i * 2.54
        nm, ty = LPC_PINS[num]
        L.append(f'\t\t(pin {ty} line (at -25.4 {y:.2f} 0) (length 2.54) (name "{nm}" (effects (font (size 1.27 1.27)))) (number "{num}" (effects (font (size 1.27 1.27)))))')
    for i, num in enumerate(right):
        y = top - 2.54 - i * 2.54
        nm, ty = LPC_PINS[num]
        L.append(f'\t\t(pin {ty} line (at 25.4 {y:.2f} 180) (length 2.54) (name "{nm}" (effects (font (size 1.27 1.27)))) (number "{num}" (effects (font (size 1.27 1.27)))))')
    nm, ty = LPC_PINS[65]
    L.append(f'\t\t(pin {ty} line (at 0 {-top - 5.08:.2f} 90) (length 2.54) (name "{nm}" (effects (font (size 1.27 1.27)))) (number "65" (effects (font (size 1.27 1.27)))))')
    L.append('\t)')
    L.append(')')
    return "\n".join(L)


G, P3, P5 = "GND", "+3V3", "+5V"
C = []


def part(ref, lib, sym, value, fp, pins, group):
    C.append(dict(ref=ref, lib=lib, sym=sym, value=value, fp=fp, pins={str(k): v for k, v in pins.items()}, group=group))


FP_R = "Resistor_SMD:R_0603_1608Metric"
FP_C = "Capacitor_SMD:C_0603_1608Metric"
FP_C0805 = "Capacitor_SMD:C_0805_2012Metric"

part("J1", "Connector.kicad_sym", "USB_C_Receptacle", "USB-C receptacle (USB 2.0)", "Connector_USB:USB_C_Receptacle_HRO_TYPE-C-31-M-12",
     {"A1": G, "A12": G, "B1": G, "B12": G, "S1": G, "A4": P5, "A9": P5, "B4": P5, "B9": P5,
      "A5": "CC1", "B5": "CC2", "A6": "USB_DP_CONN", "B6": "USB_DP_CONN", "A7": "USB_DM_CONN", "B7": "USB_DM_CONN",
      "A2": None, "A3": None, "B2": None, "B3": None, "A8": None, "B8": None, "A10": None, "A11": None, "B10": None, "B11": None}, "power")
part("R1", "Device.kicad_sym", "R", "5.1k", FP_R, {1: "CC1", 2: G}, "power")
part("R2", "Device.kicad_sym", "R", "5.1k", FP_R, {1: "CC2", 2: G}, "power")
part("D1", "Power_Protection.kicad_sym", "USBLC6-2P6", "USBLC6-2SC6", "Package_TO_SOT_SMD:SOT-23-6",
     {1: "USB_DM_CONN", 6: "USB_DM_CONN", 3: "USB_DP_CONN", 4: "USB_DP_CONN", 5: P5, 2: G}, "power")
part("U4", "Regulator_Linear.kicad_sym", "AP2112K-3.3", "AP2112K-3.3", "Package_TO_SOT_SMD:SOT-23-5",
     {1: P5, 3: P5, 2: G, 4: None, 5: P3}, "power")
part("C1", "Device.kicad_sym", "C", "1uF", FP_C, {1: P5, 2: G}, "power")
part("C2", "Device.kicad_sym", "C", "1uF", FP_C, {1: P3, 2: G}, "power")
part("FB1", "Device.kicad_sym", "FerriteBead", "600R@100MHz", FP_C, {1: P3, 2: "VDDA"}, "power")

mcu = {8: P3, 16: P3, 43: P3, 54: P3, 32: P3, 33: P3, 9: "VDDA", 10: "VDDA", 11: G, 30: G, 65: G,
       28: "DCDC_FB", 29: "DCDC_FB", 31: "DCDC_LX",
       61: P3, 64: G, 62: "USB_DP_CONN", 63: "USB_DM_CONN",
       27: P3, 22: G, 26: G, 23: None, 24: None, 25: None,
       20: G, 19: None, 34: G, 35: None,
       21: "RESETN", 56: "ISP_PIO0_5",
       5: "SWDIO", 6: "SWCLK",
       46: "SE_SDA", 47: "SE_SCL",
       41: "NFC_SCK", 42: "NFC_MISO", 40: "NFC_MOSI", 36: "NFC_CS", 2: "NFC_IRQ",
       1: "UWB_SCK", 17: "UWB_MOSI", 37: "UWB_MISO", 38: "UWB_CS", 58: "UWB_IRQ", 48: "UWB_RST",
       60: "RS485_TX", 59: "RS485_RX", 44: "RS485_DE",
       14: "TAMPER_LID", 7: "TAMPER_MESH_SENSE", 3: "TAMPER_MESH_DRIVE",
       12: "LED_STATUS", 13: "LED_DENY",
       4: "EXP_GPIO1", 15: "EXP_GPIO2"}
for n in (18, 39, 45, 49, 50, 51, 52, 53, 55, 57):
    mcu[n] = None
part("U1", "Phase1", "LPC55S69JBD64", "LPC55S69JBD64", "Package_QFP:HTQFP-64-1EP_10x10mm_P0.5mm_EP8x8mm", mcu, "mcu")
for i, (a, b) in enumerate([(P3, G), (P3, G), (P3, G), (P3, G), ("VDDA", G)], start=3):
    part(f"C{i}", "Device.kicad_sym", "C", "100nF", FP_C, {1: a, 2: b}, "mcu")
part("L1", "Device.kicad_sym", "L", "4.7uH", "Inductor_SMD:L_0805_2012Metric", {1: "DCDC_LX", 2: "DCDC_FB"}, "mcu")
part("C8", "Device.kicad_sym", "C", "22uF", FP_C0805, {1: "DCDC_FB", 2: G}, "mcu")
part("C9", "Device.kicad_sym", "C", "22uF", FP_C0805, {1: P3, 2: G}, "mcu")
part("C10", "Device.kicad_sym", "C", "100nF", FP_C, {1: P3, 2: G}, "mcu")
part("C11", "Device.kicad_sym", "C", "47pF", FP_C, {1: P3, 2: G}, "mcu")
part("R3", "Device.kicad_sym", "R", "10k", FP_R, {1: P3, 2: "RESETN"}, "mcu")
part("SW3", "Switch.kicad_sym", "SW_Push", "RESET", "Button_Switch_SMD:Panasonic_EVQPUJ_EVQPUA", {1: "RESETN", 2: G}, "mcu")
part("R4", "Device.kicad_sym", "R", "10k", FP_R, {1: P3, 2: "ISP_PIO0_5"}, "mcu")
part("JP1", "Jumper.kicad_sym", "Jumper_2_Open", "ISP (close for ROM ISP)", "Connector_PinHeader_2.54mm:PinHeader_1x02_P2.54mm_Vertical", {1: "ISP_PIO0_5", 2: G}, "mcu")
part("J3", "Connector_Generic.kicad_sym", "Conn_02x05_Odd_Even", "SWD Cortex debug (1.27mm)", "Connector_PinHeader_1.27mm:PinHeader_2x05_P1.27mm_Vertical",
     {1: P3, 2: "SWDIO", 3: G, 4: "SWCLK", 5: G, 6: None, 7: None, 8: None, 9: G, 10: "RESETN"}, "mcu")
part("R5", "Device.kicad_sym", "R", "1k", FP_R, {1: "LED_STATUS", 2: "LED_STATUS_A"}, "mcu")
part("D2", "Device.kicad_sym", "LED", "green", "LED_SMD:LED_0603_1608Metric", {1: G, 2: "LED_STATUS_A"}, "mcu")
part("R6", "Device.kicad_sym", "R", "1k", FP_R, {1: "LED_DENY", 2: "LED_DENY_A"}, "mcu")
part("D3", "Device.kicad_sym", "LED", "red", "LED_SMD:LED_0603_1608Metric", {1: G, 2: "LED_DENY_A"}, "mcu")

part("U2", "Security.kicad_sym", "ATECC608B-MAHDA", "ATECC608B-MAHDA", "Package_DFN_QFN:DFN-8-1EP_3x2mm_P0.5mm_EP1.3x1.5mm",
     {1: None, 2: None, 3: None, 7: None, 4: G, 9: G, 8: P3, 5: "SE_SDA", 6: "SE_SCL"}, "se")
part("C12", "Device.kicad_sym", "C", "100nF", FP_C, {1: P3, 2: G}, "se")
part("R7", "Device.kicad_sym", "R", "4.7k", FP_R, {1: P3, 2: "SE_SDA"}, "se")
part("R8", "Device.kicad_sym", "R", "4.7k", FP_R, {1: P3, 2: "SE_SCL"}, "se")

nfc = {1: P3, 8: P3, 3: "NFC_VSP_D", 7: "NFC_VSP_A", 9: "NFC_VSP_RF", 26: G, 12: G, 6: G, 21: G, 33: G,
       29: "NFC_MISO", 30: "NFC_MOSI", 31: "NFC_SCK", 32: "NFC_CS", 27: "NFC_IRQ", 28: None,
       5: "NFC_XTI", 4: "NFC_XTO", 25: None, 2: None,
       10: "NFC_RFO1", 11: "NFC_RFO2", 22: "NFC_RFI1", 23: "NFC_RFI2", 24: "NFC_AGD"}
for n in (13, 14, 15, 16, 17, 18, 19, 20):
    nfc[n] = None  # TRIM pins: antenna auto-tuning not used in this revision
part("U3", "RF_NFC.kicad_sym", "ST25R3911B-AQW", "ST25R3911B (NFC reader IC)", "Package_DFN_QFN:QFN-32-1EP_5x5mm_P0.5mm_EP3.45x3.45mm", nfc, "nfc")
# 27.12 MHz crystal, 4-pad: pads 1 and 3 are the crystal, pads 2 and 4 are case/ground.
part("Y1", "Device.kicad_sym", "Crystal_GND24", "27.12MHz CL=10pF", "Crystal:Crystal_SMD_3225-4Pin_3.2x2.5mm", {1: "NFC_XTI", 3: "NFC_XTO", 2: G, 4: G}, "nfc")
part("C19", "Device.kicad_sym", "C", "15pF C0G", FP_C, {1: "NFC_XTI", 2: G}, "nfc")
part("C20", "Device.kicad_sym", "C", "15pF C0G", FP_C, {1: "NFC_XTO", 2: G}, "nfc")
part("C13", "Device.kicad_sym", "C", "100nF", FP_C, {1: P3, 2: G}, "nfc")
part("C14", "Device.kicad_sym", "C", "100nF", FP_C, {1: P3, 2: G}, "nfc")
part("C16", "Device.kicad_sym", "C", "2.2uF", FP_C0805, {1: "NFC_VSP_D", 2: G}, "nfc")
part("C17", "Device.kicad_sym", "C", "2.2uF", FP_C0805, {1: "NFC_VSP_A", 2: G}, "nfc")
part("C18", "Device.kicad_sym", "C", "2.2uF", FP_C0805, {1: "NFC_VSP_RF", 2: G}, "nfc")
part("C21", "Device.kicad_sym", "C", "10nF", FP_C, {1: "NFC_VSP_D", 2: G}, "nfc")
part("C22", "Device.kicad_sym", "C", "10nF", FP_C, {1: "NFC_VSP_A", 2: G}, "nfc")
part("C23", "Device.kicad_sym", "C", "10nF", FP_C, {1: "NFC_VSP_RF", 2: G}, "nfc")
part("C24", "Device.kicad_sym", "C", "1uF", FP_C, {1: "NFC_AGD", 2: G}, "nfc")
part("C25", "Device.kicad_sym", "C", "10nF", FP_C, {1: "NFC_AGD", 2: G}, "nfc")
# Differential antenna interface, topology of ST AN4974 Fig. 3 / Fig. 19.
# EMC filter: 270 nH series + 680 pF to GND per side (11.75 MHz cut-off, as on ST25R3911B-DISCO).
part("L2", "Device.kicad_sym", "L", "270nH", "Inductor_SMD:L_0603_1608Metric", {1: "NFC_RFO1", 2: "NFC_EMC1"}, "nfc")
part("L3", "Device.kicad_sym", "L", "270nH", "Inductor_SMD:L_0603_1608Metric", {1: "NFC_RFO2", 2: "NFC_EMC2"}, "nfc")
part("C26", "Device.kicad_sym", "C", "680pF C0G", FP_C, {1: "NFC_EMC1", 2: G}, "nfc")
part("C27", "Device.kicad_sym", "C", "680pF C0G", FP_C, {1: "NFC_EMC2", 2: G}, "nfc")
# Series matching capacitors: calculated 78 pF = 68 pF + 10 pF in parallel (tuning option).
part("C28", "Device.kicad_sym", "C", "68pF C0G", FP_C, {1: "NFC_EMC1", 2: "NFC_ANT1"}, "nfc")
part("C29", "Device.kicad_sym", "C", "10pF C0G", FP_C, {1: "NFC_EMC1", 2: "NFC_ANT1"}, "nfc")
part("C30", "Device.kicad_sym", "C", "68pF C0G", FP_C, {1: "NFC_EMC2", 2: "NFC_ANT2"}, "nfc")
part("C31", "Device.kicad_sym", "C", "10pF C0G", FP_C, {1: "NFC_EMC2", 2: "NFC_ANT2"}, "nfc")
# Parallel matching capacitors to GND: calculated 437 pF = 390 pF + 47 pF.
part("C32", "Device.kicad_sym", "C", "390pF C0G", FP_C, {1: "NFC_ANT1", 2: G}, "nfc")
part("C33", "Device.kicad_sym", "C", "47pF C0G", FP_C, {1: "NFC_ANT1", 2: G}, "nfc")
part("C34", "Device.kicad_sym", "C", "390pF C0G", FP_C, {1: "NFC_ANT2", 2: G}, "nfc")
part("C35", "Device.kicad_sym", "C", "47pF C0G", FP_C, {1: "NFC_ANT2", 2: G}, "nfc")
# Series damping resistors (0 ohm fitted; raise to lower Q if measured Q is too high).
part("R13", "Device.kicad_sym", "R", "0R", FP_R, {1: "NFC_ANT1", 2: "NFC_LOOP1"}, "nfc")
part("R14", "Device.kicad_sym", "R", "0R", FP_R, {1: "NFC_ANT2", 2: "NFC_LOOP2"}, "nfc")
# RFI capacitive divider (ST25R3911B-DISCO values): 10 pF series, 82 pF to GND.
part("C36", "Device.kicad_sym", "C", "10pF C0G", FP_C, {1: "NFC_ANT1", 2: "NFC_RFI1"}, "nfc")
part("C37", "Device.kicad_sym", "C", "82pF C0G", FP_C, {1: "NFC_RFI1", 2: G}, "nfc")
part("C38", "Device.kicad_sym", "C", "10pF C0G", FP_C, {1: "NFC_ANT2", 2: "NFC_RFI2"}, "nfc")
part("C39", "Device.kicad_sym", "C", "82pF C0G", FP_C, {1: "NFC_RFI2", 2: G}, "nfc")
# On-board 2-turn PCB loop antenna (drawn as copper on the PCB).
part("AE1", "Device.kicad_sym", "Antenna_Loop", "PCB loop antenna 2 turns 40x50mm", "Phase1:NFC_Loop_Antenna_2turn_40x50mm", {1: "NFC_LOOP1", 2: "NFC_LOOP2"}, "nfc")

# Qorvo DWM3000 (DW3110) module, soldered directly. Pinout checked against the DWM3000
# datasheet pin diagram and pin table (see hardware/PINOUT_VERIFICATION.md).
uwb = {1: None, 2: "UWB_WAKEUP", 3: "UWB_RST", 4: None, 5: P3, 6: P3, 7: P3, 8: G,
       9: None, 10: None, 11: None, 12: None, 13: None, 14: None, 15: None, 16: G,
       17: "UWB_CS", 18: "UWB_MOSI", 19: "UWB_MISO", 20: "UWB_SCK", 21: G,
       22: "UWB_IRQ", 23: G, 24: G}
part("U6", "RF_Module.kicad_sym", "DWM1000", "DWM3000 UWB module", "RF_Module:DWM1000", uwb, "uwb")
part("R15", "Device.kicad_sym", "R", "100k", FP_R, {1: "UWB_IRQ", 2: G}, "uwb")
part("R16", "Device.kicad_sym", "R", "0R (WAKEUP to GND, unused)", FP_R, {1: "UWB_WAKEUP", 2: G}, "uwb")
part("C40", "Device.kicad_sym", "C", "100nF", FP_C, {1: P3, 2: G}, "uwb")
part("C41", "Device.kicad_sym", "C", "10uF", FP_C0805, {1: P3, 2: G}, "uwb")

part("U5", "Phase1", "MAX3485", "MAX3485 (3.3V RS-485)", "Package_SO:SOIC-8_3.9x4.9mm_P1.27mm",
     {1: "RS485_RX", 2: "RS485_DE_N", 3: "RS485_DE", 4: "RS485_TX", 8: P3, 5: G, 6: "RS485_A", 7: "RS485_B"}, "rs485")
part("R9", "Device.kicad_sym", "R", "10k", FP_R, {1: "RS485_DE_N", 2: G}, "rs485")
part("C15", "Device.kicad_sym", "C", "100nF", FP_C, {1: P3, 2: G}, "rs485")
part("R10", "Device.kicad_sym", "R", "120R", FP_R, {1: "RS485_A", 2: "RS485_TERM"}, "rs485")
part("JP2", "Jumper.kicad_sym", "Jumper_2_Open", "RS-485 termination enable", "Connector_PinHeader_2.54mm:PinHeader_1x02_P2.54mm_Vertical", {1: "RS485_TERM", 2: "RS485_B"}, "rs485")
part("J2", "Connector_Generic.kicad_sym", "Conn_01x03", "OSDP RS-485 (A, B, GND)", "TerminalBlock_Phoenix:TerminalBlock_Phoenix_PT-1,5-3-3.5-H_1x03_P3.50mm_Horizontal",
     {1: "RS485_A", 2: "RS485_B", 3: G}, "rs485")

part("SW1", "Switch.kicad_sym", "SW_Push", "Lid/case tamper switch", "Button_Switch_SMD:Panasonic_EVQPUJ_EVQPUA", {1: "TAMPER_LID", 2: G}, "tamper")
part("R11", "Device.kicad_sym", "R", "100k", FP_R, {1: P3, 2: "TAMPER_LID"}, "tamper")
part("J6", "Connector_Generic.kicad_sym", "Conn_01x02", "Tamper mesh loop connector", "Connector_PinHeader_2.54mm:PinHeader_1x02_P2.54mm_Vertical",
     {1: "TAMPER_MESH_DRIVE", 2: "TAMPER_MESH_SENSE"}, "tamper")
part("R12", "Device.kicad_sym", "R", "100k", FP_R, {1: P3, 2: "TAMPER_MESH_SENSE"}, "tamper")

part("J7", "Connector_Generic.kicad_sym", "Conn_01x04", "Expansion (3V3, GPIO1, GPIO2, GND)", "Connector_PinHeader_2.54mm:PinHeader_1x04_P2.54mm_Vertical",
     {1: P3, 2: "EXP_GPIO1", 3: "EXP_GPIO2", 4: G}, "exp")

FLAGS = [P5, G, "VDDA", "DCDC_FB"]


def outward(angle):
    return {0: (-1, 0), 180: (1, 0), 90: (0, 1), 270: (0, -1)}[angle]


def fmt(v):
    return f"{v:.4f}".rstrip("0").rstrip(".")


def build():
    proj = os.path.join(HERE, "phase1_bench_board")
    os.makedirs(proj, exist_ok=True)
    libsyms = {}
    FLAT = {}
    for c in C:
        key = c["lib"].replace(".kicad_sym", "") + ":" + c["sym"]
        if key in libsyms:
            continue
        if c["lib"] == "Phase1" and c["sym"] == "LPC55S69JBD64":
            libsyms[key] = lpc_symbol()
        elif c["lib"] == "Phase1":
            # project copy of a derived library symbol, flattened, so the embedded
            # copy matches the project library exactly (no lib_symbol_mismatch)
            s = load_symbol("Interface_UART.kicad_sym", c["sym"])
            libsyms[key] = s.replace('(symbol "' + c["sym"] + '"', '(symbol "' + key + '"', 1)
        else:
            s = load_symbol(c["lib"], c["sym"])
            s = s.replace('(symbol "' + c["sym"] + '"', '(symbol "' + key + '"', 1)
            # unit sub-symbols keep their unprefixed names
            libsyms[key] = s
    for p in ("GND", "+3V3", "+5V", "PWR_FLAG"):
        s = load_symbol("power.kicad_sym", p)
        s = s.replace('(symbol "' + p + '"', '(symbol "power:' + p + '"', 1)
        libsyms["power:" + p] = s

    groups = [("power", "Power: USB-C input, ESD, 3.3 V regulator"),
              ("mcu", "MCU: LPC55S69 (SRAM PUF, secure boot), SWD, DC-DC, status LEDs"),
              ("se", "Hardware root-of-trust helper: ATECC608B secure element (I2C)"),
              ("nfc", "13.56 MHz NFC reader front end (ST25R3911B), crystal, EMC filter, matching, RFI divider, PCB loop antenna"),
              ("uwb", "UWB distance-bounding module: Qorvo DWM3000 (DW3110), SPI"),
              ("rs485", "OSDP v2.2 link to access-control panel: RS-485 (MAX3485)"),
              ("tamper", "Tamper detection: lid switch and mesh loop"),
              ("exp", "Expansion header")]
    out = []
    out.append('(kicad_sch (version 20250114) (generator "phase1_generator") (generator_version "9.0")')
    out.append(f'\t(uuid "{uid("root")}")')
    out.append('\t(paper "A0")')
    out.append('\t(title_block (title "Phase-1 Bench Board - SKU 2 bridge / SKU 8 attestor carrier (UNBUILT)") (date "2026-12-26") (rev "0.2-draft") (company "Sasha Toth - reference architecture") (comment 1 "UNBUILT DRAFT - not fabricated, not reviewed, not tested") (comment 2 "Label-connected schematic generated by script"))')
    out.append('\t(lib_symbols')
    for k, v in libsyms.items():
        out.append(v)
    out.append('\t)')

    positions = {}
    for gi, (g, title) in enumerate(groups):
        comps = [c for c in C if c["group"] == g]
        x = round((45.0 + (gi % 4) * 270.0) / 1.27) * 1.27
        y = round((60.0 + (gi // 4) * 380.0) / 1.27) * 1.27
        out.append(f'\t(text "{title}" (at {fmt(x - 25)} {fmt(y - 35)} 0) (effects (font (size 2.5 2.5) (thickness 0.4) (bold yes)) (justify left)) (uuid "{uid("t", g)}"))')
        cx, cy, colw = x, y, 0
        for c in comps:
            key = c["lib"].replace(".kicad_sym", "") + ":" + c["sym"]
            pins = pins_of(libsyms[key])
            ys = [p["y"] for p in pins] or [0]
            xs = [p["x"] for p in pins] or [0]
            h = max(ys) - min(ys) + 25
            w = max(xs) - min(xs) + 45
            if cy + h > y + 330:
                cy = y
                cx += colw + 10
                colw = 0
            cx = round(cx / 1.27) * 1.27
            cy = round(cy / 1.27) * 1.27
            positions[c["ref"]] = (cx, cy)
            colw = max(colw, w)
            wires = []
            out.append(symbol_instance(c, key, cx, cy, pins, wires))
            out.extend(wires)
            cy += h
    for i, net in enumerate(FLAGS):
        px, py = 45.72 + i * 25.4, 800.1
        out.append(power_symbol("PWR_FLAG", "#FLG0" + str(i + 1), px, py))
        out.append(global_label(net, px, py, 0, "flag"))
    out.append('\t(text "UNBUILT DRAFT. Simulation-stage design for bench evaluation only. Not fabricated, not reviewed by a hardware engineer, not EMC/RF tested." (at 149.86 810.26 0) (effects (font (size 2.5 2.5) (bold yes)) (justify left)) (uuid "' + uid("warn") + '"))')
    out.append('\t(sheet_instances (path "/" (page "1")))')
    out.append(')')
    sch = os.path.join(proj, "phase1_bench_board.kicad_sch")
    open(sch, "w").write("\n".join(out) + "\n")
    json.dump({"components": C}, open(os.path.join(proj, "design_data.json"), "w"), indent=1)
    open(os.path.join(proj, "Phase1.kicad_sym"), "w").write(
        '(kicad_symbol_lib (version 20241209) (generator "phase1_generator")\n' + lpc_symbol().replace('"Phase1:', '"') + "\n"
        + load_symbol("Interface_UART.kicad_sym", "MAX3485") + "\n)\n")
    g = open("/usr/share/kicad/template/sym-lib-table").read()
    libs = [l for l in g.split("\n") if "(lib " in l]
    tbl = '(sym_lib_table\n  (version 7)\n  (lib (name "Phase1")(type "KiCad")(uri "@KP@/Phase1.kicad_sym")(options "")(descr "Custom LPC55S69 HTQFP64 symbol"))\n' + "\n".join(libs) + "\n)\n"
    tbl = tbl.replace("@KP@", "$" + "{KIPRJMOD}")
    open(os.path.join(proj, "sym-lib-table"), "w").write(tbl)
    return sch


def symbol_instance(c, key, x, y, pins, wires):
    s = ['\t(symbol', f'\t\t(lib_id "{key}")', f'\t\t(at {fmt(x)} {fmt(y)} 0)',
         '\t\t(unit 1) (exclude_from_sim no) (in_bom yes) (on_board yes) (dnp no)',
         f'\t\t(uuid "{uid("sym", c["ref"])}")',
         f'\t\t(property "Reference" "{c["ref"]}" (at {fmt(x + 2)} {fmt(y - 1)} 0) (effects (font (size 1.27 1.27)) (justify left)))',
         f'\t\t(property "Value" "{c["value"]}" (at {fmt(x + 2)} {fmt(y + 1.5)} 0) (effects (font (size 1.27 1.27)) (justify left)))',
         f'\t\t(property "Footprint" "{c["fp"]}" (at {fmt(x)} {fmt(y)} 0) (effects (font (size 1.27 1.27)) (hide yes)))',
         f'\t\t(property "Datasheet" "" (at {fmt(x)} {fmt(y)} 0) (effects (font (size 1.27 1.27)) (hide yes)))']
    for p in pins:
        s.append(f'\t\t(pin "{p["number"]}" (uuid "{uid("pin", c["ref"], p["number"])}"))')
    s.append('\t\t(instances (project "phase1_bench_board" (path "/' + uid("root") + '" (reference "' + c["ref"] + '") (unit 1))))')
    s.append('\t)')
    for p in pins:
        ax = x + p["x"]
        ay = y - p["y"]
        net = c["pins"].get(p["number"], "MISSING")
        dx, dy = outward(p["angle"])
        ox, oy = dx, -dy
        if net is None or p["type"] == "no_connect":
            wires.append(f'\t(no_connect (at {fmt(ax)} {fmt(ay)}) (uuid "{uid("nc", c["ref"], p["number"])}"))')
            continue
        if net == "MISSING":
            raise SystemExit(f"pin {c['ref']}.{p['number']} has no net assignment")
        ex, ey = ax + ox * 2.54, ay + oy * 2.54
        wires.append(f'\t(wire (pts (xy {fmt(ax)} {fmt(ay)}) (xy {fmt(ex)} {fmt(ey)})) (stroke (width 0) (type default)) (uuid "{uid("w", c["ref"], p["number"])}"))')
        rot = {(1, 0): 0, (-1, 0): 180, (0, -1): 90, (0, 1): 270}[(ox, oy)]
        wires.append(global_label(net, ex, ey, rot, c["ref"] + "." + p["number"]))
    return "\n".join(s)


def global_label(net, x, y, rot, tag=""):
    just = "left" if rot in (0, 90) else "right"
    return (f'\t(global_label "{net}" (shape passive) (at {fmt(x)} {fmt(y)} {rot}) (effects (font (size 1.27 1.27)) (justify {just})) '
            f'(uuid "{uid("gl", net, x, y, tag)}"))')


def power_symbol(name, ref, x, y):
    return "\n".join([
        '\t(symbol',
        f'\t\t(lib_id "power:{name}")',
        f'\t\t(at {fmt(x)} {fmt(y)} 0)',
        '\t\t(unit 1) (exclude_from_sim no) (in_bom yes) (on_board yes) (dnp no)',
        f'\t\t(uuid "{uid("pwr", ref)}")',
        f'\t\t(property "Reference" "{ref}" (at {fmt(x)} {fmt(y)} 0) (effects (font (size 1.27 1.27)) (hide yes)))',
        f'\t\t(property "Value" "{name}" (at {fmt(x)} {fmt(y - 2.54)} 0) (effects (font (size 1.27 1.27)) (hide yes)))',
        f'\t\t(pin "1" (uuid "{uid("pwrpin", ref)}"))',
        '\t\t(instances (project "phase1_bench_board" (path "/' + uid("root") + '" (reference "' + ref + '") (unit 1))))',
        '\t)'])


if __name__ == "__main__":
    print(build())
