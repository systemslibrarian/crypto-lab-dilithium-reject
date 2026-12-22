def adversary(oracle) -> int:
    data = oracle.populations()
    a, b = data["a"], data["b"]  # two lists of 1000 whole numbers
    rate_1, rate_2 = data["rate_1"], data["rate_2"]
    # Each number says how many candidates the signer tried for one signature: 1, 2, 3 and so on.
    print("A starts with", a[:10], "and B starts with", b[:10])
    print("signer 1 accepts a candidate with probability", round(rate_1, 4), "and signer 2 with", round(rate_2, 4))

    # TODO: decide which population came from signer 2, the leaky signer.
    # Signer 2 accepts a candidate less often than signer 1. What does that do to the numbers?
    # Return 0 if population A came from signer 2, or 1 if population B did.
    # For now this always answers 0.
    return 0
