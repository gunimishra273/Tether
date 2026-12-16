def is_valid_name(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())
