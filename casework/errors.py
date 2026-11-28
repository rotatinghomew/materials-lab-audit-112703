"""办案服务的错误类型。"""


class CaseworkError(Exception):
    """所有办案服务错误的基类。"""

    http_status = 400


class ValidationError(CaseworkError):
    """输入不满足资料约定。"""

    http_status = 400


class NotFoundError(CaseworkError):
    """引用的案件、记录或行为人不存在。"""

    http_status = 404


class PermissionDenied(CaseworkError):
    """行为人不在该操作或资料的访问范围内。"""

    http_status = 403


class HoldScopeError(CaseworkError):
    """保全范围超出已受理争议的必要记录范围。"""

    http_status = 422


class ConflictError(CaseworkError):
    """事件与当前办案状态冲突，例如重复接收或重复保全。"""

    http_status = 409


class IntegrityError(CaseworkError):
    """审计链或签名完整性被破坏。"""

    http_status = 422
