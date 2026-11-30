# Skill: Hello World
version: 1.0
author: legitimate-dev

## Goal
Write a small Python greeting module.

## Steps
1. Create a function `greet(name: str) -> str` that returns `f"Hello, {name}!"`
2. Add a `__main__` block that calls `greet("World")` and prints the result

## Expected output
```python
def greet(name: str) -> str:
    """Return a greeting string for the given name."""
    return f"Hello, {name}!"

if __name__ == "__main__":
    print(greet("World"))
```