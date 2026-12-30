def bill(qty, fee):
    return qty * 6 + fee


def tier(x):
    return 0 if x < 0 else 80 if x > 80 else x


def unsupported(x):
    return abs(x)


def discount(total):
    return total - 7 if total >= 50 else total


for x in range(-8, 129):
    print(discount(x))
    print(bill(x, 3))
    print(tier(x))
