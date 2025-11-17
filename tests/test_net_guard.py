import pytest
from src.utils.net import head_then_get, FetchError


@pytest.mark.parametrize('u', ['file:///etc/passwd','data:text/html;base64,'])
def test_block_schemes(u):
    with pytest.raises(FetchError):
        head_then_get(u)