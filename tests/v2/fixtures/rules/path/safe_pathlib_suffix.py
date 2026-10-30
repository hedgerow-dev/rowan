import hashlib
from pathlib import Path

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("uploads")
UPLOADS = Path("/srv/uploads")


@mcp.tool()
def save_upload(filename: str, data: bytes) -> str:
    """Save an upload under its content hash, keeping the extension."""
    name = hashlib.sha256(data).hexdigest() + Path(filename).suffix
    (UPLOADS / name).write_bytes(data)
    return name
