def adversary(oracle) -> int:
    data = oracle.populations()
    a, b = data["a"], data["b"]

    # A signer that accepts a candidate with probability p needs 1 / p candidates per
    # signature on average: 5.14 for signer 1 and about 7.43 for the leaky signer 2.
    # Over 1000 signatures the difference adds up to about 2292 candidates, while the
    # random spread of that difference (its standard deviation) is only about 263.
    # So the population with the larger total almost always came from signer 2.
    #
    # No other program has a better chance of winning. Compare how likely these two lists are
    # when A came from signer 2 with how likely they are when B did. Only the difference
    # between the two totals matters for this comparison, and signer 2 is always the more
    # likely source of the larger total.
    total_a = sum(a)
    total_b = sum(b)
    return 0 if total_a > total_b else 1
