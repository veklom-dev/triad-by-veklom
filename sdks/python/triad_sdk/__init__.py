"""Official zero-dependency Python SDK for Triad by Veklom."""

from .client import TriadApiError, TriadClient

__all__ = ["TriadClient", "TriadApiError"]
__version__ = "2.0.0"
