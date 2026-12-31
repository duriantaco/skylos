from shop.models import Order

print(Order.objects.get(pk=1).receipt())
