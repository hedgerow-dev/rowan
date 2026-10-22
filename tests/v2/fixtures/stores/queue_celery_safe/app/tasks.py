import os

from celery import shared_task

FORMATS = {"pdf": "pdf", "html": "html"}


@shared_task(name="reports.render")
def render_report(report_id, title):
    # Only the id reaches the shell; the caller's title is stored, never run.
    os.system(f"render-report --id {int(report_id)}")
    return title
