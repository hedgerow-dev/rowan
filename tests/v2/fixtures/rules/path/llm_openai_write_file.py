from openai import OpenAI

client = OpenAI()


def save_summary(text: str) -> str:
    response = client.chat.completions.create(
        model="gpt-4o",
        messages=[{"role": "user", "content": "Suggest a file name for:\n" + text}],
    )
    filename = response.choices[0].message.content.strip()
    with open("/srv/summaries/" + filename, "w") as f:  # expect: llm_output
        f.write(text)
    return filename
