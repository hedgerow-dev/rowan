from django.db import models


class Export(models.Model):
    filename = models.CharField(max_length=255)
    title = models.CharField(max_length=255)
