# Pinout checks, UWB module, and NFC antenna

Author attribution: Sasha Toth reference architecture.

**Unbuilt design.** Nothing on this board has been fabricated or measured.

## Pinouts checked against documentation

| Part | Result |
|---|---|
| LPC55S69 HTQFP64 | Pin numbers and internal DC-DC values checked earlier against the LPC55S6x datasheet. |
| ATECC608B UDFN-8 | Pinout checked earlier against the ATECC608B summary datasheet. |
| AP2112K-3.3 SOT-23-5 | Pins 1 VIN, 2 GND, 3 EN, 4 NC, 5 VOUT. Matches the schematic. |
| USBLC6-2SC6 | Pins 1 and 6 are I/O1, pins 3 and 4 are I/O2, pin 2 GND, pin 5 VBUS. Matches the schematic. |
| MAX3485 SOIC-8 | Pins 1 RO, 2 RE, 3 DE, 4 DI, 5 GND, 6 A, 7 B, 8 VCC. Matches the schematic. |
| ST25R3911B QFN32 | Pins 22 and 23 are RFI1 and RFI2, the receiver inputs, not the RFO outputs. The first schematic tied them to the RFO nets. Corrected. Pin 4 XTO is connected to the crystal. Pin 24 AGD has 1 µF in parallel with 10 nF. |
| 4-pin crystal | Pads 1 and 3 are the crystal terminals. Pads 2 and 4 are ground. The earlier connection used the wrong pad as the second crystal terminal. Corrected. Load capacitors C19 and C20 are 15 pF C0G, chosen for an assumed CL of 10 pF plus about 2 pF of stray capacitance. Not measured. |

Manufacturer datasheets are linked from `hardware/DATASHEET_LINKS.md` and are not redistributed.

## UWB module selected

**Qorvo DWM3000**, based on the DW3110, IEEE 802.15.4z.

- Module size about 23 × 13 mm, 24 castellated pins.
- Pin and pitch compatible with the DWM1000 footprint used by KiCad `RF_Module:DWM1000`.
- The placeholder header J5 was replaced by U6.

| Pins | Function | Connection |
|---|---|---|
| 1 | EXTON | not connected |
| 2 | WAKEUP | R16 0 Ω to GND, held inactive |
| 3 | RSTn | UWB_RST |
| 4 | GPIO7 | not connected |
| 5 | VDD1 | +3V3 |
| 6, 7 | VDD3V3 | +3V3 |
| 8, 16, 21, 23, 24 | VSS | GND |
| 9–15 | GPIO | not connected |
| 17 | SPICSn | UWB_CS |
| 18 | SPIMOSI | UWB_MOSI |
| 19 | SPIMISO | UWB_MISO |
| 20 | SPICLK | UWB_SCK |
| 22 | IRQ/GPIO8 | UWB_IRQ, R15 100 kΩ pulldown |

C40 100 nF and C41 10 µF decouple the module. The DWM3000 PDF itself was not saved locally; the pin table was checked against datasheet text excerpts. Distance-bounding timing has not been measured.

## NFC antenna and matching

The antenna is a 2-turn rectangular PCB loop, AE1:

- outer size 40 × 50 mm
- trace width 1.0 mm
- gap between turns 0.5 mm
- estimated inductance about 526 nH, from a rectangular-loop calculation plus mutual inductance
- estimated conductor length about 348 mm

This estimate is a calculation, not a measurement. It assumes a self-resonant frequency of 80 MHz, which gives an estimated parallel capacitance of about 7.5 pF.

Matching follows the differential topology in ST AN4974 for ST25R3911B: EMC filter, series and parallel matching, receiver divider, and optional damping.

| Function | Parts | Value used |
|---|---|---|
| EMC filter | L2, L3 | 270 nH |
| EMC filter | C26, C27 | 680 pF |
| Series match | C28, C30 plus C29, C31 | 68 pF + 10 pF |
| Parallel match | C32, C34 plus C33, C35 | 390 pF + 47 pF |
| Damping | R13, R14 | 0 Ω |
| RFI divider | C36, C38 and C37, C39 | 10 pF and 82 pF |

The calculated starting point for the estimated 526 nH antenna was about 78 pF series and 437 pF parallel, targeting roughly 18 Ω at 13.56 MHz. The fitted combinations are 78 pF and 437 pF. These values are starting points for a later bench measurement with a network analyzer. They are not tuned results.

The loop copper is one continuous spiral from pad 1 to pad 2. AE1 is marked as a net-tie footprint so the intentional junction of the two turns is not treated as an accidental short. A copper-pour keepout covers the antenna area. No pour was added in this revision.

## PCB checks

KiCad 9.0.2, after routing with Freerouting 2.6.0 and manual repair of the antenna feed:

- ERC: 0 errors, 0 warnings
- DRC: 0 violations, 0 unconnected pads

Eighteen crowded reference designators were moved from silkscreen to the fabrication layer so they no longer collide. They remain visible on F.Fab and in the assembly data.

The board is still an unbuilt draft. Routing does not mean the RF layout, stack-up, or EMC behaviour has been reviewed or tested.
