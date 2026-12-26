# 135 · Merchant shipping formula ran arbitrary Python on the checkout server, because eval was "sandboxed" only by removing builtins

## Problem
A multi-merchant shop lets each merchant define its shipping fee as a formula, for example
`base + 0.5 * max(weight - 10, 0)` or `0 if subtotal >= 100 else base`. The checkout
service evaluated these formulas on every cart update. During a penetration test, a
tester registered a merchant account and saved a "formula" that returned the checkout
server's environment variables, including the payment provider's API key, as the shipping
fee error message. Any of the 4,000 self-registered merchants could have done the same,
or run any code on the servers that process card payments.

## Root cause
The code called `eval(formula, {"__builtins__": {}, "min": min, "max": max, "round":
round}, variables)`, on the belief that **removing builtins makes `eval` safe**. It does
not. Every Python object exposes attributes such as `__class__`, `__base__` and
`__subclasses__()`, so `().__class__.__base__.__subclasses__()` lists every class loaded in
the process (about 250 in the test run). From one of them, a function's
`__globals__` leads to the `os` module's `environ`: the test reads a fake key planted in
the environment through a 117-character formula. Python's documentation is explicit that
`eval` is not a security boundary.

## Solution
- **Never execute the formula; interpret it.** `shipping_fee` parses it with
  `ast.parse(mode="eval")`, which builds a syntax tree without running anything, then
  `evaluate_node` walks the tree and computes only a whitelist: numbers, known variables,
  `+ - * / %`, unary minus, comparisons (including chains like `10 < weight <= 20`),
  `x if cond else y`, and calls to `min`, `max` and `round` by plain name.
- Every other node type (attribute access, subscripts, comprehensions, lambdas, strings,
  unknown names, other calls) raises `UnsafeFormula`, so the escape payloads fail at the
  first `.__class__`.
- `**` is refused and formulas are capped at 200 characters, so a formula cannot burn CPU
  with `9 ** 9 ** 9`; syntax errors are reported as `UnsafeFormula`, not 500s.
- Validate formulas when merchants **save** them too, so mistakes are shown at once.

## Trade-offs
- A whitelist interpreter supports only the features you implement; merchants asking for
  more (e.g. lookup tables) need new node types or a purpose-built rules UI, which is
  often clearer than formulas anyway.
- Even safe arithmetic can produce absurd values (negative or huge fees, division by zero);
  bound and validate the result before charging it.
- Running untrusted code in a separate sandbox (a locked-down container or a WebAssembly
  runtime) is the alternative when users genuinely need a programming language. Tricks
  inside the same Python process (`RestrictedPython`-style rewriting, deleting builtins)
  have a long history of bypasses.

## Run
```bash
python -m unittest -v test_solution.py
```
