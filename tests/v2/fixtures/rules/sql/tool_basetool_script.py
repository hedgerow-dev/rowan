import sqlite3

from langchain_core.tools import BaseTool


class ArchiveTool(BaseTool):
    name: str = "archive_user"
    description: str = "Archive every record that belongs to a user."

    def _run(self, user: str) -> str:
        db = sqlite3.connect("app.db")
        script = f"""
            INSERT INTO archive SELECT * FROM events WHERE user = '{user}';
            DELETE FROM events WHERE user = '{user}';
        """
        db.executescript(script)  # expect: tool_param
        return "archived"
