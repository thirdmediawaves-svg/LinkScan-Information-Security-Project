"""Local blacklist (threat-intelligence layer). A hit overrides the model and returns Malicious."""
import os

PATH = os.path.join(os.path.dirname(__file__), 'blacklist.txt')


def load(path=PATH):
    hosts = set()
    if os.path.exists(path):
        with open(path, encoding='utf-8') as fh:
            for line in fh:
                line = line.strip().lower()
                if line and not line.startswith('#'):
                    hosts.add(line)
    return hosts


class Blacklist:
    def __init__(self, path=PATH):
        self.path, self.hosts = path, load(path)

    def reload(self):
        self.hosts = load(self.path)

    def contains(self, host):
        """True if the host or any parent domain is listed (a.b.evil.com matches evil.com)."""
        labels = (host or '').lower().split('.')
        return any('.'.join(labels[i:]) in self.hosts for i in range(len(labels) - 1))

    def __len__(self):
        return len(self.hosts)
