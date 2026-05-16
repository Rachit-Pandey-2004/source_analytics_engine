import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import unittest
from Analyzer.time_complexity.estimator import ComplexityEstimator
from Analyzer.core.languages import detect_language

class TestComplexityEstimator(unittest.TestCase):
    
    def setUp(self):
        self.estimator = ComplexityEstimator()
        self.lang_cfg = detect_language("test.py")

    def _analyze(self, source: str):
        return self.estimator.analyze(source.encode("utf-8"), self.lang_cfg)

    def test_o1_complexity(self):
        src = '''
def o1_func(a, b):
    return a + b
'''
        res = self._analyze(src)
        self.assertEqual(len(res), 1)
        self.assertEqual(res[0].estimated_complexity, "O(1)")

    def test_on_complexity(self):
        src = '''
def on_func(arr):
    total = 0
    for x in arr:
        total += x
    return total
'''
        res = self._analyze(src)
        self.assertEqual(res[0].estimated_complexity, "O(n)")
        
    def test_on2_complexity(self):
        src = '''
def on2_func(arr):
    for x in arr:
        for y in arr:
            print(x, y)
'''
        res = self._analyze(src)
        self.assertEqual(res[0].estimated_complexity, "O(n²)")

    def test_on3_complexity(self):
        src = '''
def on3_func(arr):
    for x in arr:
        for y in arr:
            for z in arr:
                print(x, y, z)
'''
        res = self._analyze(src)
        self.assertEqual(res[0].estimated_complexity, "O(n³)")

    def test_logarithmic(self):
        src = '''
def log_func(n):
    while n > 1:
        n //= 2
'''
        res = self._analyze(src)
        self.assertEqual(res[0].estimated_complexity, "O(log n)")
        
    def test_recursion(self):
        src = '''
def rec_func(n):
    if n == 0:
        return 0
    return rec_func(n - 1)
'''
        res = self._analyze(src)
        self.assertEqual(res[0].estimated_complexity, "O(n) or O(2^n)")
        self.assertTrue(res[0].recursive)
        
    def test_mutual_recursion(self):
        src = '''
def funcA(n):
    if n == 0: return
    funcB(n-1)

def funcB(n):
    if n == 0: return
    funcA(n-1)
'''
        res = self._analyze(src)
        self.assertEqual(len(res), 2)
        # Assuming mutual recursion sets recursive flag
        self.assertTrue(any(r.recursive for r in res))

    def test_merge_sort_divide_conquer(self):
        src = '''
def merge_sort(arr):
    if len(arr) > 1:
        mid = len(arr) // 2
        L = arr[:mid]
        R = arr[mid:]
        merge_sort(L)
        merge_sort(R)
'''
        res = self._analyze(src)
        self.assertEqual(res[0].estimated_complexity, "O(n log n)")
        self.assertEqual(res[0].algorithm, "divide_and_conquer")

    def test_binary_search(self):
        src = '''
def binary_search(arr, l, r, x):
    while l <= r:
        mid = l + (r - l) // 2
        if arr[mid] == x:
            return mid
        elif arr[mid] < x:
            l = mid + 1
        else:
            r = mid - 1
    return -1
'''
        res = self._analyze(src)
        self.assertEqual(res[0].estimated_complexity, "O(log n)")

    def test_nested_fixed_loops(self):
        src = '''
def fixed_loops():
    for i in range(10):
        for j in range(10):
            print(i, j)
'''
        res = self._analyze(src)
        # Should be O(1) if constant bounds
        self.assertEqual(res[0].estimated_complexity, "O(1)")

    def test_inefficient_membership(self):
        src = '''
def ineff_member(arr, giant_list):
    for x in arr:
        if x in giant_list:
            print("found")
'''
        res = self._analyze(src)
        self.assertIn("list membership in loop", res[0].inefficiencies)

    def test_string_concat_loop(self):
        src = '''
def concat_loop(arr):
    s = ""
    for x in arr:
        s += str(x)
    return s
'''
        res = self._analyze(src)
        self.assertIn("string concatenation inside loop", res[0].inefficiencies)

if __name__ == '__main__':
    unittest.main()
