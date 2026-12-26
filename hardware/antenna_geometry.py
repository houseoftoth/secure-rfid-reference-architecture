"""Geometry of the 2-turn PCB loop antenna, relative to the AE1 footprint origin (mm).

Outer 40 x 50 mm, trace width 1.0 mm, gap 0.5 mm. Pad 1 is the outer-turn feed,
pad 2 is the inner-turn feed. Calculated design; inductance is an estimate.
"""
W, H = 40.0, 50.0
TW, GAP = 1.0, 0.5
PITCH = TW + GAP
IW, IH = W - 2 * PITCH, H - 2 * PITCH

OUTER = [(-2.8, H / 2), (-W / 2, H / 2), (-W / 2, -H / 2), (W / 2, -H / 2), (W / 2, H / 2), (PITCH, H / 2), (PITCH, IH / 2)]
INNER = [(PITCH, IH / 2), (IW / 2, IH / 2), (IW / 2, -IH / 2), (-IW / 2, -IH / 2), (-IW / 2, IH / 2), (0.0, IH / 2), (0.0, H / 2)]
