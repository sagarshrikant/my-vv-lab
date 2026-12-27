class MacTable:
    def __init__(self):
        self.table = {}

    def learn(self, mac, port):
        self.table[mac] = port

    def lookup(self, mac):
        return self.table.get(mac)