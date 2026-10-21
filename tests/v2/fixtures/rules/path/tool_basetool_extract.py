import tarfile

from langchain_core.tools import BaseTool


class UnpackTool(BaseTool):
    name: str = "unpack_dataset"
    description: str = "Unpack a dataset archive into the data directory."

    def _run(self, archive: str) -> str:
        with tarfile.open(archive) as tar:
            tar.extractall("/srv/data")  # expect: tool_param
        return "unpacked"
