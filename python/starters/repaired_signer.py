def adversary(oracle) -> int:
    data = oracle.populations()
    a, b = data["a"], data["b"]  # two lists of 1000 whole numbers
    rate_1, rate_2 = data["rate_1"], data["rate_2"]
    print("A starts with", a[:10], "and B starts with", b[:10])
    print("signer 1 accepts a candidate with probability", round(rate_1, 4), "and signer 2 with", round(rate_2, 4))

    # TODO: paste your program from the first exercise here, without changes.
    # Signer 2 has been repaired: it now accepts as often as signer 1.
    # Predict how often your program will be right, then run it.
    # Return 0 if population A came from signer 2, or 1 if population B did.
    return 0
