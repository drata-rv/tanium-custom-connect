class ConnectorError(Exception):
    """Base class for every failure this tool raises on purpose."""


class ConfigError(ConnectorError):
    pass


class TransportError(ConnectorError):
    pass


class TaniumError(ConnectorError):
    pass


class MappingError(ConnectorError):
    pass


class SchemaMismatchError(ConnectorError):
    pass


class DrataError(ConnectorError):
    pass


class GuardError(ConnectorError):
    pass
