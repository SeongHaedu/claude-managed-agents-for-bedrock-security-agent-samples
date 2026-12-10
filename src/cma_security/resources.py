from pathlib import Path


def resource_path(relative: str) -> Path:
    """Find checked-in resources in editable installs, packaged copies in wheels."""
    checkout = Path(__file__).resolve().parents[2] / relative
    if checkout.exists():
        return checkout
    return Path(__file__).resolve().parent / "resources" / relative
