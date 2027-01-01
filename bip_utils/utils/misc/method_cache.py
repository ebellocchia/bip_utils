# Copyright (c) 2026 Emanuele Bellocchia
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in
# all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
# THE SOFTWARE.

"""Module for caching the results of the methods of a class."""

# Imports
from functools import wraps
from typing import Any, Callable, TypeVar, cast


# Type of the decorated method
MethodType = TypeVar("MethodType", bound=Callable[..., Any])


class MethodCacheConst:
    """Class container for method cache constants."""

    # Maximum number of results for each object
    RESULTS_MAX_NUM: int = 128


def cached_method(method: MethodType) -> MethodType:
    """
    Decorator to cache the results of a method inside the object it is called on.
    Differently from functools.lru_cache, which is shared by all the objects and keeps them alive, the results
    (e.g. private keys) are released together with the object.

    Args:
        method (Callable): Method to be cached, its arguments shall be hashable

    Returns:
        Callable: Cached method
    """
    # Use a string and not the method itself, otherwise the objects could not be pickled
    method_name = f"{method.__module__}.{method.__qualname__}"

    @wraps(method)
    def wrapper(self: Any, *args: Any, **kwargs: Any) -> Any:
        # Most methods have no arguments, so the name is enough (and faster) for them
        key = (method_name, args, tuple(kwargs.items())) if args or kwargs else method_name
        try:
            return self._cached_results[key]
        except AttributeError:
            # First call to a cached method of the object
            self._cached_results = {}
        except KeyError:
            pass

        result = method(self, *args, **kwargs)
        results = self._cached_results
        # Just start over when full, it only happens when iterating over a lot of indexes
        if len(results) >= MethodCacheConst.RESULTS_MAX_NUM:
            results.clear()
        results[key] = result
        return result

    return cast(MethodType, wrapper)
