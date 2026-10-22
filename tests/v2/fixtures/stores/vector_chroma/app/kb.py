import chromadb

client = chromadb.PersistentClient(path="/var/lib/kb")
notes = client.get_or_create_collection("notes")
