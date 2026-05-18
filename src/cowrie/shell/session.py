# Copyright (c) 2009-2014 Upi Tamminen <desaster@gmail.com>
# See the COPYRIGHT file for more information

# Modifications: Replaced default initFS(), openShell() and 
# execCommand() functions with their pendants from Krajčík (2025).

from __future__ import annotations

from twisted.conch.interfaces import ISession
from twisted.conch.ssh import session
from twisted.python import log
from zope.interface import implementer

from cowrie.insults import insults
from cowrie.shell import protocol
from cowrie.core.config import CowrieConfig
from cowrie.canarytoken.tokenhandler import get_or_generate_tokens


@implementer(ISession)
class SSHSessionForCowrieUser:
    def __init__(self, avatar, reactor=None):
        """
        Construct an C{SSHSessionForCowrieUser}.

        @param avatar: The L{CowrieUser} for whom this is an SSH session.
        @param reactor: An L{IReactorProcess} used to handle shell and exec
            requests. Uses the default reactor if None.
        """
        self.protocol = None
        self.avatar = avatar
        self.server = avatar.server
        self.uid = avatar.uid
        self.gid = avatar.gid
        self.username = avatar.username
        self.environ = {
            "HOME": self.avatar.home,
            "LOGNAME": self.username,
            "SHELL": "/bin/bash",
            "SHLVL": "1",
            "TMOUT": "1800",
            "UID": str(self.uid),
            "USER": self.username,
        }
        if self.uid == 0:
            self.environ["PATH"] = (
                "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
            )
        else:
            self.environ["PATH"] = (
                "/usr/local/bin:/usr/bin:/bin:/usr/local/games:/usr/games"
            )

    def initFS(self, processprotocol, context: str = "unknown") -> None:
        """
        Lazy init of attacker file system, extracting
        the transport ID and source IP from the live connection.
        """
        try:
            transport = processprotocol.session.conn.transport
            transportId = transport.transportId
            peer = transport.getPeer()
            peerStr = str(peer)
            ip = peerStr.split("host='")[1].split("'")[0]
        except Exception as e:
            log.msg(
                f"[session.py][{context}] Failed to retrieve session info: {e}",
                system="cowrie",
            )
            transportId = ""
            ip = ""

        self.server.initFileSystem(self.avatar.home, transportId, ip)

        if self.avatar.first_time:
            self.server.fs.mkdir(self.avatar.home, self.uid, self.gid, 4096, 16877)
            ssh_dir = self.avatar.home + "/.ssh"
            self.server.fs.mkdir(ssh_dir, self.uid, self.gid, 4096, 16877)

    def openShell(self, processprotocol):
        self.protocol = insults.LoggingServerProtocol(
            protocol.HoneyPotInteractiveProtocol, self
        )

        self.initFS(processprotocol, "openShell")
        
        self.protocol.fs = self.server.fs
        
        transport = processprotocol.session.conn.transport  # Object which stores the transport data
        transport_id = transport.transportId

        if CowrieConfig.getboolean('canarytoken', 'enabled'):
            self.generate_canarytokens_and_put_them_in_attacker_filesystem(transport_id)

        self.protocol.makeConnection(processprotocol)
        
        processprotocol.makeConnection(session.wrapProtocol(self.protocol))

        if self.avatar.first_time:
            self.avatar._map_special_files()

        # DEBUGCODE: create /tmp/test.txt with random number to verify per-user FS isolation
        #rand_num = str(random.randint(0, 1000))
        #tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".txt", mode="w")
        #tmp.write(rand_num)
        #tmp.close()
        #self.server.fs.mkfile("/tmp/test.txt", self.uid, self.gid, len(rand_num), 33188)
        #f = self.server.fs.getfile("/tmp/test.txt")
        #if f:
        #    f[9] = tmp.name  # A_REALFILE
    

    def generate_canarytokens_and_put_them_in_attacker_filesystem(self, transport_id: str):
        """
        Generates Canarytokens (if neccessary) and puts them in the attacker's file system.
        If the Canarytokens are already generated, and per_ip mode is active, this function
        will re-use the Canarytokens previously generated.
        """
        self.create_neccessary_subdirectories_in_attacker_filesystem()
        home_directory = self.avatar.home  # The user's home dir in the attacker file system

        tokens = get_or_generate_tokens(self.avatar.real_ip, transport_id, home_directory)

        for token_type, token_data in tokens.items():
            self.put_canarytoken_in_attacker_filesystem(
                token_data["path"],
                token_data["file_size"],
                token_data["path_on_server"]
            )


    def put_canarytoken_in_attacker_filesystem(self, path_in_attacker_filesystem: str,
                                               file_size: int,
                                               path_on_server: str):
        """
        This function creates the file in the attacker's file system.
        It maps the file in the attacker's file system to the actual file.
        """

        self.server.fs.mkfile(path_in_attacker_filesystem, 
                              self.uid, self.gid, 
                              file_size, 
                              33188)
        
        f = self.server.fs.getfile(path_in_attacker_filesystem)
        if f:
            f[9] = path_on_server  # A_REALFILE
        

    def create_neccessary_subdirectories_in_attacker_filesystem(self):
        """
        This function creates the neccessary subdirectories.
        Keep in mind these must be manually created, os.walk etc. don't work
        given this is a fake file system.
        """
        home_directory = self.avatar.home  # The user's home dir in the attacker file system

#        self.server.fs.mkdir(f'{home_directory}', self.uid, self.gid, 4096, 16877)

        #self.server.fs.mkdir(f'{home_directory}/.aws', self.uid, self.gid, 4096, 16877)
        #self.server.fs.mkdir(f'{home_directory}/.kube', self.uid, self.gid, 4096, 16877)
        #self.server.fs.mkdir(f'/etc/wireguard', self.uid, self.gid, 4096, 16877)

        directories_to_create = [
            f'{home_directory}/.aws',
            f'{home_directory}/.kube',
            f'/etc/wireguard'
        ]
        for d in directories_to_create:
            if not self.server.fs.exists(d):
                self.server.fs.mkdir(d, self.uid, self.gid, 4096, 16877)

    def getPty(self, terminal, windowSize, attrs):
        self.environ["TERM"] = terminal.decode("utf-8")
        log.msg(
            eventid="cowrie.client.size",
            width=windowSize[1],
            height=windowSize[0],
            format="Terminal Size: %(width)s %(height)s",
        )
        self.windowSize = windowSize

    def execCommand(self, processprotocol, cmd):
        self.initFS(processprotocol, "execCommand")

        self.protocol = insults.LoggingServerProtocol(
            protocol.HoneyPotExecProtocol, self, cmd
        )
        
        self.protocol.fs = self.server.fs

        transport = processprotocol.session.conn.transport  # Object which stores the transport data
        transport_id = transport.transportId

        if CowrieConfig.getboolean('canarytoken', 'enabled'):
            self.generate_canarytokens_and_put_them_in_attacker_filesystem(transport_id)
 
        if self.avatar.first_time:
            self.avatar._map_special_files()

        self.protocol.makeConnection(processprotocol)
        processprotocol.makeConnection(session.wrapProtocol(self.protocol))

    def closed(self) -> None:
        """
        this is reliably called on both logout and disconnect
        we notify the protocol here we lost the connection
        """
        if self.protocol:
            self.protocol.connectionLost("disconnected")
            self.protocol = None

    def eofReceived(self) -> None:
        if self.protocol:
            self.protocol.eofReceived()

    def windowChanged(self, windowSize):
        self.windowSize = windowSize
