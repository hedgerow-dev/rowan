import os

from celery import shared_task


@shared_task
def render_report(name, fmt):
    os.system(f"render-report --name {name} --format {fmt}")  # expect: store
