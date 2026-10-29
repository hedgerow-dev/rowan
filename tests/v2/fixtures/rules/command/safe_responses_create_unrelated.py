"""`.responses.create` on clients that are not OpenAI's."""

import os

from survey_sdk import FormsClient

forms = FormsClient()


def record(form_id: str, answer: str) -> None:
    # A forms API's responses.create stores a submission; it is not a model.
    created = forms.responses.create(form_id=form_id, model="v2", input=answer)
    os.system("archive " + created.id)


class Recorder:
    def __init__(self) -> None:
        self.forms = FormsClient()

    def save(self, answer: str) -> None:
        created = self.forms.responses.create(input=answer)
        os.system("archive " + created.output_text)
