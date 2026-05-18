# Copyright (c) 2024 Michel Oosterhof <michel@oosterhof.net>
# See the COPYRIGHT file for more information


from __future__ import annotations

from twisted.conch import avatar
from twisted.conch.error import ConchError
from twisted.conch.interfaces import IConchUser, ISession
from twisted.conch.ssh.connection import OPEN_UNKNOWN_CHANNEL_TYPE
from twisted.python import components, log
from twisted.conch.ssh import filetransfer as conchfiletransfer
from twisted.conch.interfaces import ISFTPServer
from zope.interface import implementer

from cowrie.llm import server
from cowrie.llm import session as llmsession
from cowrie.ssh import session as sshsession
from cowrie.core.config import CowrieConfig
from cowrie.llm import filetransfer


@implementer(IConchUser)
class CowrieUser(avatar.ConchUser):
    def __init__(self, username: bytes, server: server.CowrieServer, ip=None) -> None:
        avatar.ConchUser.__init__(self)
        self.username: str = username.decode("utf-8")
        self.server = server
        self.channelLookup[b"session"] = sshsession.HoneyPotSSHSession

        # Modified just like shell/avatar.py
        self.ip = ip.replace('.', '_')
        self.real_ip = ip
        self.canarytoken_context = ""

        # Same approach as shell/avatar.py:153.
        if CowrieConfig.getboolean("ssh", "sftp_enabled", fallback=False):
            self.subsystemLookup[b"sftp"] = conchfiletransfer.FileTransferServer


    def logout(self) -> None:
        log.msg(f"avatar {self.username} logging out")

    def lookupChannel(self, channelType, windowSize, maxPacket, data):
        """
        Override this to get more info on the unknown channel
        """
        klass = self.channelLookup.get(channelType, None)
        if not klass:
            raise ConchError(
                OPEN_UNKNOWN_CHANNEL_TYPE, f"unknown channel: {channelType}"
            )
        else:
            return klass(
                remoteWindow=windowSize,
                remoteMaxPacket=maxPacket,
                data=data,
                avatar=self,
            )


components.registerAdapter(llmsession.SSHSessionForCowrieUser, CowrieUser, ISession)

# Register SFTP Server adapter
# Same approach as shell/avatar.py:430
log.msg("[DEBUG][LLM/avatar.py] Registering ISFTPServer adapter for CowrieUser", system="cowrie")
components.registerAdapter(filetransfer.SFTPServerForCowrieUser, CowrieUser, ISFTPServer)