"""Registry of all checks, in run order."""
from .auth import check_error_verbosity, check_unauthenticated_access
from .batching import check_batching
from .depth import check_alias_overloading, check_query_depth
from .introspection import check_introspection
from .suggestions import check_field_suggestions

ALL_CHECKS = (
    check_introspection,
    check_query_depth,
    check_alias_overloading,
    check_batching,
    check_field_suggestions,
    check_unauthenticated_access,
    check_error_verbosity,
)

__all__ = ["ALL_CHECKS"]
