"""nmapui — a modern, learnable GUI for nmap."""

__version__ = "3.0.0"
__all__ = ["NmapX", "__version__"]


def __getattr__(name):
    # Lazy import: importing nmapui.storage / .diff / .vuln_parser / .explainer
    # for testing or scripting shouldn't require tkinter to be installed.
    # NmapX (the GUI) is the only thing that needs it, so it's deferred here.
    if name == "NmapX":
        from .gui import NmapX
        return NmapX
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

