import pytest

from scenar.cloud.armite import classify, verify_write


def test_withdrawal_binding_and_late_receipt() -> None:
    assert classify(3, 5, 6, True, True) == "earlier-dispatch"
    assert classify(7, 5, 8, True, True) == "revoked-mandate"
    assert classify(7, 5, 8, False, True) == "unmatched"
    assert classify(7, 5, 8, True, False) == "unmatched"
    assert classify(5, 5, 9, True, True) == "unmatched"


def test_reject_authentication_failures_and_hidden_writes() -> None:
    for status, code in [
        (401, "AuthenticationFailed"),
        (403, "InvalidToken"),
        (404, "BlobNotFound"),
    ]:
        with pytest.raises(ValueError):
            verify_write(status, code, ("a", "one"), ("a", "one"), "b", False)
    with pytest.raises(ValueError):
        verify_write(403, "AuthorizationPermissionMismatch", ("a", "one"), ("a", "two"), "b", False)


def test_no_projection_without_binding():
    from scenar.cloud.azure_export import observations

    with pytest.raises(ValueError):
        observations({"binding": {"exclusive": False}})


def test_ingress_barrier_covers_non_blob_calls():
    from scenar.cloud.armite import ingress_records

    log = (
        "time=t level=INFO msg=request id=one plane=blob method=PUT path=/reports/daily.csv status=201\n"
        "time=t level=INFO msg=request id=two plane=arm method=GET path=/subscriptions status=200\n"
    )
    assert set(ingress_records(log)) == {"one", "two"}
    with pytest.raises(ValueError):
        ingress_records(log + log)
