def adversary(oracle) -> int:
    data = oracle.populations()
    a, b = data["a"], data["b"]

    # The same program as in the first exercise. Signer 2 now accepts as often as
    # signer 1, so both totals come from the same distribution. Which one is larger
    # does not depend on the hidden bit, so this program is right in half of the games
    # on average.
    total_a = sum(a)
    total_b = sum(b)
    return 0 if total_a > total_b else 1
