def get_home_directory(username: str) -> str:
    """
    Simple helper function to get the home directory for a username
    """
    if username == "root":
        return "/root"
    return f"/home/{username}"
