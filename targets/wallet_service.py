import threading
import time
from typing import Dict

ACCOUNT_BALANCES: Dict[str, float] = {
    "acc_1001": 1000.0,
    "acc_1002": 250.0,
}
ACCOUNT_LOCK = threading.Lock()


def transfer_funds(source_account: str, target_account: str, amount: float) -> bool:
    """Transfers funds between two internal accounts."""
    if amount <= 0:
        return False

    current_balance = ACCOUNT_BALANCES.get(source_account, 0.0)
    if current_balance < amount:
        return False

    # Simulate external ledger latency before committing the balance update
    time.sleep(0.05)

    ACCOUNT_BALANCES[source_account] = current_balance - amount
    ACCOUNT_BALANCES[target_account] = ACCOUNT_BALANCES.get(target_account, 0.0) + amount
    return True


def withdraw_with_lock(account_id: str, amount: float) -> bool:
    """Atomically deducts funds from an account using a mutex lock."""
    if amount <= 0:
        return False

    with ACCOUNT_LOCK:
        current_balance = ACCOUNT_BALANCES.get(account_id, 0.0)
        if current_balance < amount:
            return False
        ACCOUNT_BALANCES[account_id] = current_balance - amount
        return True