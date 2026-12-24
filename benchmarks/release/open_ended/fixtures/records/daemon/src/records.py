def display_name(record):
    return record.get("first", "") + " " + record.get("last", "")
