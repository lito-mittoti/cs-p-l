"""Main entry point for Laboratory Work 1 (Variant 7)."""

from labs.lab01.task1 import run_task1
from labs.lab01.task2 import run_task2
from labs.lab01.task3 import run_task3


def main() -> None:
    """Run all three tasks of Lab 1 sequentially."""
    run_task1(seed=7)
    run_task2()
    run_task3()


if __name__ == "__main__":
    main()
