def normalize(value):
    """Prepare text for matching."""
    return value.lower()


def same_text(left, right):
    return normalize(left) == normalize(right)
