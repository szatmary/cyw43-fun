"""Saving that fails, for tests/homekit_board.py and tests/homekit_ble_board.py: the phone, the chip and the flash have
to agree on the pairings all the same."""

import time

from homekit_controller import Controller, Refused, add_pairing, list_pairings, remove_pairing

UNKNOWN = 1  # an error number of HomeKit


def refused(call, *arguments):
    try:
        call(*arguments)
    except Refused as e:
        assert e.args == (UNKNOWN,), e.args
    else:
        raise AssertionError("no error")


def saving_fails(b, code):
    b.fresh()
    time.sleep(1)  # new keys are saved first
    for how in "fail 1", "stall 7000":
        owner, c = Controller(), b.connect()
        K = owner.setup_prove(c, code, *owner.setup_start(c))
        b.command(how)
        b.wait(how.split()[0])
        start = time.time()
        refused(owner.setup_exchange, c, K)
        print(f"pair-setup with {how}: an error after {time.time() - start:.1f} s")
        time.sleep(3)  # until it goes on
        assert not b.restart(), "paired after an error"
        time.sleep(1)
    owner, c = b.paired()
    add_pairing(c, Controller(b"guest"))
    before = list_pairings(c)
    for how in "fail 1", "stall 7000":
        for call, argument in (add_pairing, Controller(b"other")), (remove_pairing, b"guest"), (remove_pairing, owner.name):
            b.command(how)
            b.wait(how.split()[0])
            refused(call, c, argument)
            assert list_pairings(c) == before
            time.sleep(3)
            assert b.restart(), "no pairings after an error"
            c = b.secured(owner)
            assert list_pairings(c) == before
    print("changes with an error: nothing has changed, also after a restart")
    remove_pairing(c, owner.name)
    b.wait("paired 0")
