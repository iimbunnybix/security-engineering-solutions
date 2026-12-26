import os
import unittest

from solution import UnsafeFormula, naive_shipping_fee, shipping_fee

ORDER = {"weight": 14.0, "subtotal": 80.0, "base": 4.99}
TIERED = "base + 0.5 * max(weight - 10, 0)"
FREE_OVER_100 = "0 if subtotal >= 100 else base"

# Reaches every class loaded in the interpreter, starting from an empty tuple.
SUBCLASS_ESCAPE = "().__class__.__base__.__subclasses__()"
# Uses a loaded class's function globals to reach the os module's environment.
ENVIRONMENT_ESCAPE = (
    "[c for c in ().__class__.__base__.__subclasses__() if c.__name__ == '_wrap_close']"
    "[0].__init__.__globals__['environ']"
)


class ReproduceProblem(unittest.TestCase):
    def test_normal_formula_works_with_eval(self):
        self.assertAlmostEqual(naive_shipping_fee(TIERED, ORDER), 6.99)

    def test_formula_without_builtins_still_reaches_every_loaded_class(self):
        classes = naive_shipping_fee(SUBCLASS_ESCAPE, ORDER)
        self.assertGreater(len(classes), 100)

    def test_formula_reads_server_environment_variables(self):
        fake_secret = "test-" + "value-" + str(os.getpid())
        os.environ["PAYMENT_PROVIDER_KEY"] = fake_secret
        try:
            environment = naive_shipping_fee(ENVIRONMENT_ESCAPE, ORDER)
            self.assertEqual(environment["PAYMENT_PROVIDER_KEY"], fake_secret)
        finally:
            del os.environ["PAYMENT_PROVIDER_KEY"]


class FixComputesLegitimateFormulas(unittest.TestCase):
    def test_tiered_weight_formula(self):
        self.assertAlmostEqual(shipping_fee(TIERED, ORDER), 6.99)

    def test_conditional_free_shipping(self):
        self.assertEqual(shipping_fee(FREE_OVER_100, ORDER), 4.99)
        self.assertEqual(shipping_fee(FREE_OVER_100, dict(ORDER, subtotal=120.0)), 0)

    def test_chained_comparison(self):
        self.assertEqual(shipping_fee("2 if 10 < weight <= 20 else 9", ORDER), 2)

    def test_round_and_negative_numbers(self):
        self.assertEqual(shipping_fee("round(base * 1.2, 2) - -1", ORDER), 6.99)


class FixRefusesEverythingElse(unittest.TestCase):
    def assertRefused(self, formula):
        with self.assertRaises(UnsafeFormula):
            shipping_fee(formula, ORDER)

    def test_attribute_access_is_refused(self):
        self.assertRefused(SUBCLASS_ESCAPE)

    def test_environment_escape_is_refused(self):
        self.assertRefused(ENVIRONMENT_ESCAPE)

    def test_subscripts_and_comprehensions_are_refused(self):
        self.assertRefused("[weight for weight in (1, 2)][0]")

    def test_other_function_calls_are_refused(self):
        self.assertRefused("open('/etc/passwd')")

    def test_unknown_variables_are_refused(self):
        self.assertRefused("__import__")

    def test_strings_are_refused(self):
        self.assertRefused("'a' * 10")

    def test_power_is_refused_to_prevent_cpu_exhaustion(self):
        self.assertRefused("9 ** 9 ** 9")

    def test_overlong_formula_is_refused(self):
        self.assertRefused("1 + " * 100 + "1")

    def test_syntax_error_is_reported_as_unsafe_formula(self):
        self.assertRefused("base +")

    def test_lambda_is_refused(self):
        self.assertRefused("(lambda: 1)()")



if __name__ == "__main__":
    unittest.main()
