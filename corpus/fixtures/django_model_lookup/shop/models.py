from django.db import models


def total_with_tax(total):
    return total * 2


def never_called():
    return 0


class Order(models.Model):
    total = models.IntegerField()

    def receipt(self):
        return total_with_tax(self.total)
