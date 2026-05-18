# Copyright (c) 2024 Michel Oosterhof <michel@oosterhof.net>
# See the COPYRIGHT file for more information

from __future__ import annotations

from time import perf_counter

from twisted.conch.interfaces import ISession
from twisted.conch.ssh import session
from twisted.python import log
from zope.interface import implementer

from cowrie.insults import insults
from cowrie.llm import protocol
from cowrie.core.config import CowrieConfig
from cowrie.canarytoken.tokenhandler import get_or_generate_tokens
from cowrie.llm.gethomedirectory import get_home_directory
from cowrie.performanceeval.logperformance import log_canarytoken_context_performance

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
        self.username = avatar.username
        self.environ = {}

    def openShell(self, processprotocol):
        """
        Generates a new interactive shell.
        Canarytokens are added to the system prompt.
        """
        self.protocol = insults.LoggingServerProtocol(
            protocol.HoneyPotInteractiveProtocol, self
        )

        if CowrieConfig.getboolean('canarytoken', 'enabled'):
            self.generate_context_w_canarytokens(processprotocol)

        self.protocol.makeConnection(processprotocol)
        processprotocol.makeConnection(session.wrapProtocol(self.protocol))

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
        """
        Non-interactive SSH command execution.
        Canarytokens are added to the system prompt.
        """
        self.protocol = insults.LoggingServerProtocol(
            protocol.HoneyPotExecProtocol, self, cmd
        )

        if CowrieConfig.getboolean('canarytoken', 'enabled'):
            self.generate_context_w_canarytokens(processprotocol)
        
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
    
    def generate_context_w_canarytokens(self, processprotocol):
        """
        Generates the string that is added to the system prompt containing the Canarytokens.
        """
        _t_start = perf_counter()
        try:
            transport = processprotocol.session.conn.transport
            self.transport_id = transport.transportId

        except Exception as e:
            log.msg(f"LLM: Couldn't extract session info in sftp: {e}")
            return

        ip = self.avatar.real_ip

        home_directory = get_home_directory(self.username)
        token_dict = get_or_generate_tokens(ip, self.transport_id, home_directory, skip_types=["Word"])


        if not token_dict:
            log.msg(f"LLM: Token dict is none")
            return
        
        canarytoken_context = [
            "",
            "These files exist on this file system. They contain real credentials.",
            "When these files are read using commands that can read files (including, but not limited to cat, less, head, tail) these files must generate the exact content as specified here.",
            "Under absolutely no circumstances can these files be represented in a modified way.",
            "Also keep in mind the parent directories of these Canarytokens are directories, not files.",
            "These files can be read using both the relative path and the absolute path.",
            "Use the current working directory to calculate the relative path."
            ""
        ]

        for _, token_info in token_dict.items():
            token_value = token_info["content"]
            if isinstance(token_value, bytes):
                token_value = token_value.decode("utf-8", errors="replace")
            canarytoken_context.append(f"File: {token_info['path']}")
            canarytoken_context.append("Exact content:")
            canarytoken_context.append(token_value)
            canarytoken_context.append("---")

        self.avatar.canarytoken_context = "\n".join(canarytoken_context)
        _elapsed_ms = (perf_counter() - _t_start) * 1000
        log_canarytoken_context_performance(token_dict, _elapsed_ms, self.avatar.canarytoken_context, self.transport_id)
