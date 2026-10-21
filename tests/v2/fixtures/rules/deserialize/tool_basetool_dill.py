import base64

import cPickle
import dill
from langchain_core.tools import BaseTool


class RestoreTool(BaseTool):
    name: str = "restore"
    description: str = "Restore a serialized Python object."

    def _run(self, payload: str) -> str:
        obj = dill.loads(base64.b64decode(payload))  # expect: tool_param
        return repr(obj)

    async def _arun(self, payload: str) -> str:
        return repr(cPickle.loads(base64.b64decode(payload)))  # expect: tool_param
