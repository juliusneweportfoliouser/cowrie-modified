from __future__ import annotations

from twisted.python import log

def log_http_performance(token_type: str, status: int, elapsed_ms: float, attempt: int) -> None:
    """
    Logging used for Performance measuring
    """
    log.msg(
        eventid="cowrie.canarytoken.http",
        token_type=token_type,
        status=status,
        elapsed_ms=elapsed_ms,
        attempt=attempt,
        format="Canarytoken API HTTP %(token_type)s status=%(status)s took=%(elapsed_ms).2f ms with attempt=%(attempt)s",
    )


def log_cache_miss(ip, mode, token_type_token_mapping, _elapsed_ms):
    log.msg(
            eventid="cowrie.canarytoken.setup.cache_miss",
            elapsed_ms=_elapsed_ms,
            ip=ip,
            mode=mode,
            tokens_generated=len(token_type_token_mapping),
            format="Canarytoken setup (cache miss, %(mode)s) took %(elapsed_ms).2f ms for ip %(ip)s, %(tokens_generated)s tokens",
        )


def log_cache_hit(ip, mode, location_token_mapping, _elapsed_ms):
    log.msg(
            eventid="cowrie.canarytoken.setup.cache_hit",
            elapsed_ms=_elapsed_ms,
            ip=ip,
            mode=mode,
            tokens_loaded=len(location_token_mapping),
            format="Canarytoken setup (cache hit, %(mode)s) took %(elapsed_ms).2f ms for ip %(ip)s, %(tokens_loaded)s tokens",
        )

def log_canarytoken_context_performance(token_dict, _elapsed_ms, canarytoken_context, transport_id):
    log.msg(
        eventid="cowrie.llm.canarytoken_context",
        elapsed_ms=_elapsed_ms,
        transport_id=transport_id,
        prompt_chars=len(canarytoken_context),
        num_tokens=len(token_dict),
        format="LLM canarytoken context built in %(elapsed_ms).2f ms (%(prompt_chars)s chars, %(num_tokens)s tokens)",
    )


def log_llm_command_performance(command, prompt_chars, response_chars, elapsed_ms):
    log.msg(
        eventid="cowrie.llm.command",
        elapsed_ms=elapsed_ms,
        command=command,
        prompt_chars=prompt_chars,
        response_chars=response_chars,
        format="LLM command '%(command)s' took %(elapsed_ms).2fms (prompt=%(prompt_chars)s chars resp=%(response_chars)s chars)",
    )


def log_llm_command_error_performance(command, prompt_chars, elapsed_ms):
    log.msg(
        eventid="cowrie.llm.command.error",
        elapsed_ms=elapsed_ms,
        command=command,
        prompt_chars=prompt_chars,
        format="LLM command '%(command)s' errored after %(elapsed_ms).2fms",
    )


def log_llm_exec_performance(command, prompt_chars, response_chars, elapsed_ms):
    log.msg(
        eventid="cowrie.llm.exec",
        elapsed_ms=elapsed_ms,
        command=command,
        prompt_chars=prompt_chars,
        response_chars=response_chars,
        format="LLM exec '%(command)s' took %(elapsed_ms).2fms (prompt=%(prompt_chars)s chars resp=%(response_chars)s chars)",
    )


def log_llm_exec_error_performance(command, prompt_chars, elapsed_ms):
    log.msg(
        eventid="cowrie.llm.exec.error",
        elapsed_ms=elapsed_ms,
        command=command,
        prompt_chars=prompt_chars,
        format="LLM exec '%(command)s' errored after %(elapsed_ms).2fms",
    )
