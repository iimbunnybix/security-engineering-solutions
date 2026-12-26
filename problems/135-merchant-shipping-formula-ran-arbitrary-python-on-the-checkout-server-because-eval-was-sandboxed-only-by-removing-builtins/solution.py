"""Evaluate merchant shipping formulas with a whitelist, never with eval().

Merchants write shipping fees as formulas such as
``base + 0.5 * max(weight - 10, 0)``. The checkout service ran them with
``eval(formula, {"__builtins__": {}}, variables)``, believing that removing
builtins made eval safe. It does not: any Python object leads, through
attributes like ``__class__`` and ``__subclasses__``, to every class loaded in
the process, and from there to files, environment variables and secrets.
This module parses the formula into a syntax tree and evaluates only a small
whitelist of node types: numbers, known variables, arithmetic, comparisons,
conditionals and three safe functions.
"""
from __future__ import annotations

import ast
import operator
from typing import Callable

MAX_FORMULA_LENGTH = 200

BINARY_OPERATORS: dict[type, Callable[[float, float], float]] = {
    ast.Add: operator.add, ast.Sub: operator.sub,
    ast.Mult: operator.mul, ast.Div: operator.truediv, ast.Mod: operator.mod,
}
# ast.Pow is left out on purpose: 9 ** 9 ** 9 would burn CPU for minutes.
UNARY_OPERATORS: dict[type, Callable[[float], float]] = {
    ast.USub: operator.neg, ast.UAdd: operator.pos,
}
COMPARISONS: dict[type, Callable[[float, float], bool]] = {
    ast.Lt: operator.lt, ast.LtE: operator.le, ast.Gt: operator.gt,
    ast.GtE: operator.ge, ast.Eq: operator.eq, ast.NotEq: operator.ne,
}
ALLOWED_FUNCTIONS: dict[str, Callable[..., float]] = {"min": min, "max": max, "round": round}


class UnsafeFormula(ValueError):
    """The formula uses something outside the whitelist."""


def naive_shipping_fee(formula: str, variables: dict[str, float]) -> object:
    """Original code: eval with builtins removed, which is not a sandbox."""
    # The only names offered are the variables and min/max/round; it looked locked down.
    namespace = {"__builtins__": {}, "min": min, "max": max, "round": round}
    return eval(formula, namespace, dict(variables))  # noqa: S307 - the bug


def evaluate_node(node: ast.AST, variables: dict[str, float]) -> float:
    """Evaluate one whitelisted node; anything else raises UnsafeFormula."""
    if isinstance(node, ast.Constant) and type(node.value) in (int, float):
        return node.value
    if isinstance(node, ast.Name):
        if node.id not in variables:
            raise UnsafeFormula(f"unknown variable {node.id!r}")
        return variables[node.id]
    if isinstance(node, ast.BinOp) and type(node.op) in BINARY_OPERATORS:
        left = evaluate_node(node.left, variables)
        right = evaluate_node(node.right, variables)
        return BINARY_OPERATORS[type(node.op)](left, right)
    if isinstance(node, ast.UnaryOp) and type(node.op) in UNARY_OPERATORS:
        return UNARY_OPERATORS[type(node.op)](evaluate_node(node.operand, variables))
    if isinstance(node, ast.Compare):
        return evaluate_comparison(node, variables)
    if isinstance(node, ast.IfExp):
        # Only the chosen branch is evaluated, as in Python.
        if evaluate_node(node.test, variables):
            return evaluate_node(node.body, variables)
        return evaluate_node(node.orelse, variables)
    if isinstance(node, ast.Call):
        return evaluate_call(node, variables)
    # Attributes, subscripts, comprehensions, lambdas, strings... all refused.
    raise UnsafeFormula(f"{type(node).__name__} is not allowed in formulas")


def evaluate_comparison(node: ast.Compare, variables: dict[str, float]) -> bool:
    """Evaluate a chain such as 'a < b <= c' with whitelisted comparison operators."""
    left = evaluate_node(node.left, variables)
    for operator_node, right_node in zip(node.ops, node.comparators):
        if type(operator_node) not in COMPARISONS:
            raise UnsafeFormula(f"{type(operator_node).__name__} is not allowed")
        right = evaluate_node(right_node, variables)
        if not COMPARISONS[type(operator_node)](left, right):
            return False
        left = right
    return True


def evaluate_call(node: ast.Call, variables: dict[str, float]) -> float:
    """Allow only min/max/round called by plain name with positional arguments."""
    if not isinstance(node.func, ast.Name) or node.func.id not in ALLOWED_FUNCTIONS:
        raise UnsafeFormula("only min, max and round may be called")
    if node.keywords:
        raise UnsafeFormula("keyword arguments are not allowed")
    arguments = [evaluate_node(argument, variables) for argument in node.args]
    return ALLOWED_FUNCTIONS[node.func.id](*arguments)


def shipping_fee(formula: str, variables: dict[str, float]) -> float:
    """Fixed code: parse, check every node against the whitelist, then compute."""
    if len(formula) > MAX_FORMULA_LENGTH:
        raise UnsafeFormula(f"formula longer than {MAX_FORMULA_LENGTH} characters")
    try:
        tree = ast.parse(formula, mode="eval")
    except SyntaxError as error:
        raise UnsafeFormula(f"not a valid formula: {error.msg}") from None
    return evaluate_node(tree.body, variables)
