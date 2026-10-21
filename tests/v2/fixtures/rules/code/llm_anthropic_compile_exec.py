import anthropic

client = anthropic.Anthropic()


def transform(rows: list, instruction: str) -> list:
    message = client.messages.create(
        model="claude-sonnet-4-5",
        max_tokens=1024,
        messages=[{"role": "user", "content": "Python expression over `rows` to " + instruction}],
    )
    source = message.content[0].text
    code = compile(source, "<generated>", "eval")
    return eval(code, {"__builtins__": {}}, {"rows": rows})  # expect: llm_output
