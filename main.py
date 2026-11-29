import socket
import sys

from cli_parser import parse_config
from traceroute import start


def main():
    try:
        config = parse_config()
        start(config)
    except PermissionError:
        print("Требуется sudo", file=sys.stderr)
    except (socket.gaierror, ValueError) as e:
        print("Неверный хост", file=sys.stderr)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()