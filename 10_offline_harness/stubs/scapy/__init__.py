"""Stand in for the scapy package so that importing it needs no scapy and no
radio.

matrix.py does ``from scapy.all import AsyncSniffer, conf, sendp`` at import
time, so the only way to exercise it with no radio is to shadow the real
package. Putting this directory first on PYTHONPATH does that. The three
names live in ``all.py`` beside this file; this module exists only so that
``import scapy`` succeeds.

REQUIREMENTS
    Nothing. Not imported directly: it is reached whenever the stubs
    directory precedes site-packages on PYTHONPATH.

OUTPUT
    None. Declares ``__version__`` so that anything checking the version can
    see at once that this is not the real package.
"""
__version__ = "0.0-harness-stub"
