#!/usr/bin/env python3
"""Create a PLACED PCB (routing is done afterwards) for the unbuilt Phase-1 bench board.

Footprints and nets come from the schematic netlist. Placement is a simple
grouped arrangement; there is no routing, no copper pour and no RF layout.
"""
import os
import sys

import pcbnew

HERE = os.path.dirname(os.path.abspath(__file__))
PROJ = os.path.join(HERE, "phase1_bench_board")
NET = sys.argv[1] if len(sys.argv) > 1 else "/tmp/net.sexpr"
FPDIR = "/usr/share/kicad/footprints"

# placement groups: ref -> (x_mm, y_mm, rotation)
PLACE = {
    # power, left edge
    "J1": (8, 12, 90), "R1": (16, 6, 0), "R2": (16, 9, 0), "D1": (17, 15, 0),
    "U4": (24, 12, 0), "C1": (22, 6, 0), "C2": (27, 6, 0), "FB1": (30, 18, 0),
    # MCU centre
    "U1": (48, 32, 0),
    "C3": (38, 22, 0), "C4": (42, 22, 0), "C5": (54, 22, 0), "C6": (58, 22, 0), "C7": (36, 27, 0),
    "L1": (38, 42, 0), "C8": (42, 42, 0), "C9": (54, 42, 0), "C10": (58, 42, 0), "C11": (61, 42, 0),
    "R3": (33, 27, 90), "SW3": (30, 35, 0), "R4": (33, 44, 90), "JP1": (30, 42, 0),
    "J3": (48, 8, 0),
    "R5": (62, 28, 90), "D2": (62, 31, 0), "R6": (62, 34, 90), "D3": (62, 37, 0),
    # secure element
    "U2": (36, 14, 0), "C12": (33, 18, 0), "R7": (39, 18, 0), "R8": (42, 18, 0),
    # NFC reader and crystal
    "U3": (74, 24, 0), "Y1": (74, 33, 0), "C19": (70, 33, 90), "C20": (78, 33, 90),
    "C13": (68, 20, 0), "C14": (80, 20, 0),
    "C16": (68, 15, 0), "C21": (68, 17.5, 0), "C17": (74, 15, 0), "C22": (74, 17.5, 0),
    "C18": (80, 15, 0), "C23": (80, 17.5, 0), "C24": (83.5, 36.5, 0), "C25": (87, 36.5, 0),
    # NFC matching, to the right of U3, feeding the loop antenna
    "L2": (86, 20, 0), "L3": (86, 28, 0),
    "C26": (89, 17, 90), "C27": (89, 31, 90),
    "C28": (92, 20, 0), "C29": (92, 22.5, 0), "C30": (92, 28, 0), "C31": (92, 30.5, 0),
    "C32": (95, 17, 90), "C33": (95, 22.5, 90), "C34": (95, 28, 90), "C35": (95, 31, 90),
    "C36": (98, 20, 0), "C37": (98, 17, 90), "C38": (98, 28, 0), "C39": (98, 31, 90),
    "R13": (101, 22, 0), "R14": (101, 26, 0),
    "AE1": (126, 38, 0),
    # UWB module, antenna end toward the top edge
    "U6": (76, 58, 0),
    "R15": (87, 62, 90), "R16": (90, 62, 90), "C40": (64, 62, 0), "C41": (64, 66, 0),
    # RS-485 bottom
    "U5": (23, 50, 0), "R9": (29, 50, 90), "C15": (17, 50, 90), "R10": (24, 56, 0), "JP2": (29, 56, 0),
    "J2": (10, 60, 0),
    # tamper
    "SW1": (42, 60, 0), "R11": (48, 60, 90), "J6": (54, 60, 0), "R12": (59, 60, 90),
    # expansion
    "J7": (36, 50, 0),
}
BOARD_W, BOARD_H = 150.0, 76.0


def parse(text):
    tokens = []
    i = 0
    while i < len(text):
        c = text[i]
        if c.isspace():
            i += 1
        elif c in "()":
            tokens.append(c)
            i += 1
        elif c == '"':
            j = i + 1
            buf = []
            while text[j] != '"':
                if text[j] == "\\":
                    buf.append(text[j + 1])
                    j += 2
                else:
                    buf.append(text[j])
                    j += 1
            tokens.append(("s", "".join(buf)))
            i = j + 1
        else:
            j = i
            while j < len(text) and not text[j].isspace() and text[j] not in "()":
                j += 1
            tokens.append(("s", text[i:j]))
            i = j
    pos = 0

    def rd():
        nonlocal pos
        t = tokens[pos]
        pos += 1
        if t == "(":
            lst = []
            while tokens[pos] != ")":
                lst.append(rd())
            pos += 1
            return lst
        return t[1]

    return rd()


def find(node, key):
    return [x for x in node if isinstance(x, list) and x and x[0] == key]


tree = parse(open(NET).read())
comps = {}
for c in find(find(tree, "components")[0], "comp"):
    ref = find(c, "ref")[0][1]
    val = find(c, "value")[0][1]
    fp = find(c, "footprint")
    comps[ref] = (val, fp[0][1] if fp else "")
padnets = {}
for n in find(find(tree, "nets")[0], "net"):
    name = find(n, "name")[0][1]
    for node in find(n, "node"):
        padnets[(find(node, "ref")[0][1], find(node, "pin")[0][1])] = name

board = pcbnew.BOARD()
nets = {}
for name in sorted(set(padnets.values())):
    ni = pcbnew.NETINFO_ITEM(board, name)
    board.Add(ni)
    nets[name] = ni

missing = []
for ref, (val, fpname) in sorted(comps.items()):
    if ref.startswith("#"):
        continue
    lib, name = fpname.split(":")
    fp = pcbnew.FootprintLoad(os.path.join(PROJ, lib + ".pretty") if lib == "Phase1" else os.path.join(FPDIR, lib + ".pretty"), name)
    if fp is None:
        missing.append((ref, fpname))
        continue
    fp.SetReference(ref)
    fp.SetValue(val)
    x, y, rot = PLACE.get(ref, (5, 5, 0))
    fp.SetPosition(pcbnew.VECTOR2I(pcbnew.FromMM(x), pcbnew.FromMM(y)))
    fp.SetOrientationDegrees(rot)
    for pad in fp.Pads():
        net = padnets.get((ref, pad.GetNumber()))
        if net:
            pad.SetNet(nets[net])
    board.Add(fp)

# board outline
pts = [(0, 0), (BOARD_W, 0), (BOARD_W, BOARD_H), (0, BOARD_H), (0, 0)]
for (x1, y1), (x2, y2) in zip(pts, pts[1:]):
    seg = pcbnew.PCB_SHAPE(board)
    seg.SetShape(pcbnew.SHAPE_T_SEGMENT)
    seg.SetStart(pcbnew.VECTOR2I(pcbnew.FromMM(x1), pcbnew.FromMM(y1)))
    seg.SetEnd(pcbnew.VECTOR2I(pcbnew.FromMM(x2), pcbnew.FromMM(y2)))
    seg.SetLayer(pcbnew.Edge_Cuts)
    seg.SetWidth(pcbnew.FromMM(0.1))
    board.Add(seg)

for txt, x, y, size in (
    ("PHASE-1 BENCH BOARD rev 0.2 - UNBUILT DRAFT", 50, 73.5, 1.2),
    ("Sasha Toth reference architecture - simulation stage", 30, 2.5, 1.0),
):
    t = pcbnew.PCB_TEXT(board)
    t.SetText(txt)
    t.SetPosition(pcbnew.VECTOR2I(pcbnew.FromMM(x), pcbnew.FromMM(y)))
    t.SetLayer(pcbnew.F_SilkS)
    t.SetTextSize(pcbnew.VECTOR2I(pcbnew.FromMM(size), pcbnew.FromMM(size)))
    t.SetTextThickness(pcbnew.FromMM(0.15))
    board.Add(t)

for hx, hy in ((3, 3), (BOARD_W - 3, 3), (3, BOARD_H - 3), (BOARD_W - 3, BOARD_H - 3)):
    h = pcbnew.FootprintLoad(os.path.join(FPDIR, "MountingHole.pretty"), "MountingHole_3.2mm_M3")
    h.SetReference("H%d" % (len([f for f in board.GetFootprints() if f.GetReference().startswith("H")]) + 1))
    h.SetPosition(pcbnew.VECTOR2I(pcbnew.FromMM(hx), pcbnew.FromMM(hy)))
    h.Reference().SetVisible(False)
    h.Value().SetVisible(False)
    board.Add(h)

out = os.path.join(PROJ, "phase1_bench_board.kicad_pcb")
pcbnew.SaveBoard(out, board)
print("saved", out, "missing footprints:", missing)
unplaced = [r for r in comps if not r.startswith("#") and r not in PLACE]
print("unplaced:", unplaced)
