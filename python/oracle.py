"""Public constructor."""

from labkit.game import KeyGame


def create_game(exercise="erased", random_bytes=None):
    """Create one fresh game: you broke into a forward-secure signer."""
    return KeyGame(exercise) if random_bytes is None else KeyGame(exercise, random_bytes)


__all__ = ["create_game"]
