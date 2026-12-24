#!/bin/sh
# Build the small repository shown in the demo: `main`, then a branch with two problems.
#   sh make_repo.sh NEW_FOLDER
set -eu
mkdir "${1:?usage: sh make_repo.sh NEW_FOLDER}"
cd "$1"
mkdir tests
git init -qb main .
git config user.name demo && git config user.email demo@example.invalid
cat > billing.py <<'PY'
def charge(order):
    return {"id": order["id"], "charged": order["total"]}


def total_with_tax(total, rate):
    return round(total * (1 + rate), 2)
PY
cat > tests/test_billing.py <<'PY'
from billing import charge, total_with_tax


def test_charge():
    assert charge({"id": 7, "total": 20})["charged"] == 20


def test_no_charge_for_empty_order():
    assert charge({"id": 8, "total": 0})["charged"] == 0


def test_tax_is_rounded():
    assert total_with_tax(19.99, 0.09) == 21.79
PY
touch conftest.py
printf '[project]\nname = "shop"\nversion = "1.0"\n' > pyproject.toml
printf '__pycache__/\n.pytest_cache/\n.skylos/\n' > .gitignore
git add -A && git commit -qm "Shop"
git checkout -qb agent/refunds
cat > refunds.py <<'PY'
from billing import issue_refund


def refund(order):
    receipt = issue_refund(order["id"], order["total"])
    return {"refunded": receipt["amount"]}


if __name__ == "__main__":
    print(refund({"id": 7, "total": 20}))
PY
sed -i.bak '/^def test_tax_is_rounded/,$d' tests/test_billing.py && rm tests/test_billing.py.bak
sed -i.bak -e :a -e '/^\n*$/{$d;N;ba' -e '}' tests/test_billing.py && rm tests/test_billing.py.bak
git add -A && git commit -qm "Add refunds"
