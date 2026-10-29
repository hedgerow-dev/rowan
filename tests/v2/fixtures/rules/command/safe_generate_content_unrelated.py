"""`.models.generate_content` on a CMS client, not Google GenAI's."""

import os

from cms_sdk import Client

cms = Client()


def publish(slug: str) -> None:
    # A CMS renders a page from its own templates; not model output.
    page = cms.models.generate_content(model="article", contents=slug)
    os.system("deploy " + page.text)
