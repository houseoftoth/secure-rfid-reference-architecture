"""Phase-1 software simulation for the Sasha Toth reference architecture.

SIMULATION ONLY. Nothing in this package runs on, measures, or validates real
hardware, RF timing, or silicon PUFs. It models the protocol logic of
SKU 7 (LocalCore), SKU 2 (GovWorker / OSDP bridge) and SKU 8 (AirGap Node
Attestor) so the logic can be exercised and tested before any bench work.
"""

__version__ = "0.1.0"
SIMULATION_NOTICE = (
    "SIMULATION ONLY - protocol-logic model, not hardware validation."
)
