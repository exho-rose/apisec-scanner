from . import headers, cors, jwt_check, rate_limit, verbose_errors, http_methods

ALL_CHECKS = [
    headers.run,
    cors.run,
    jwt_check.run,
    rate_limit.run,
    verbose_errors.run,
    http_methods.run,
]
