import sqlite3

import chromadb

client = chromadb.PersistentClient(path="/var/lib/kb")
# A different collection, which no request writes to.
collection = client.get_collection(name="saved_queries")


def top_saved_query(question):
    hits = collection.query(query_texts=[question], n_results=1)
    db = sqlite3.connect("reports.db")
    return db.execute(hits["documents"][0][0]).fetchall()
