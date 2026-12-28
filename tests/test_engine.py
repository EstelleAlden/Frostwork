import pytest

from frostwork import UnsupportedSelector, extract


HTML = """<!doctype html><html><body>
<section class="card"><h2>First</h2><a href="/one">One</a><p>alpha <b>bold</b> omega</p></section>
<section class="card"><h2>Second</h2><a href="/two">Two</a><p>beta</p></section>
</body></html>"""


def test_primitive_extract_returns_one_column_per_query():
    assert extract(
        HTML,
        ["h2::text", ".card a::attr(href)", "//section/p/text()"],
    ) == [["First", "Second"], ["/one", "/two"], ["alpha ", " omega", "beta"]]


def test_primitive_extract_accepts_bytes_and_explicit_syntax():
    columns = extract(
        HTML.encode(),
        [("h2::text", "css"), ("//a/@href", "xpath")],
    )
    assert columns == [["First", "Second"], ["/one", "/two"]]


def test_xpath_attribute_axis_handles_descendant_and_direct_child_paths():
    html = """<html><body>
    <div id="outer"><span id="inner"></span></div>
    <p id="sibling"></p>
    </body></html>"""

    assert extract(html, [("//@id", "xpath")]) == [
        ["outer", "inner", "sibling"]
    ]
    assert extract(html, [("//div/@id", "xpath")]) == [["outer"]]
    assert extract(html, [("//div//@id", "xpath")]) == [
        ["outer", "inner"]
    ]


def test_primitive_extract_rejects_mapping_and_bare_selector_string():
    with pytest.raises(TypeError):
        extract(HTML, {"title": "h2::text"})
    with pytest.raises(TypeError):
        extract(HTML, "h2::text")


def test_primitive_extract_strict_false_keeps_other_columns():
    assert extract(HTML, ["h2::text", "a:hover"], strict=False) == [
        ["First", "Second"],
        [],
    ]


def test_primitive_extract_strict_rejects_unsupported_selector():
    with pytest.raises(UnsupportedSelector):
        extract(HTML, ["h2::text", "a:hover"])


def test_css4_selector_and_xpath_function_support():
    assert extract(HTML, ["section.card:first-child h2::text"]) == [["First"]]
    assert extract(HTML, ["normalize-space(//section[1]/h2)"]) == [["First"]]


def test_css_text_pseudo_element_returns_direct_text_nodes():
    assert extract(HTML, ["p::text"]) == [["alpha ", " omega", "beta"]]
    assert extract(HTML, ["section ::text"]) == [
        ["First", "One", "alpha ", "bold", " omega", "Second", "Two", "beta"]
    ]


def test_css_attribute_pseudo_element_can_read_descendant_attributes():
    assert extract(HTML, ["section ::attr(href)"]) == [["/one", "/two"]]


def test_xpath_reverse_and_forward_sibling_axes_return_document_order():
    html = """<html><body>
    <section id="one"><span>1</span></section>
    <section id="two"><span>2</span></section>
    <section id="three"><span>3</span></section>
    </body></html>"""

    # XPath reverse-axis predicates select from the nearest preceding sibling,
    # while the returned node sequence must still be in document order.
    assert extract(html, [("//section[3]/preceding-sibling::section/@id", "xpath")]) == [
        ["one", "two"]
    ]
    assert extract(html, [("//section[1]/following-sibling::section/@id", "xpath")]) == [
        ["two", "three"]
    ]


def test_xpath_union_of_nested_nodes_is_returned_in_document_order():
    html = """<html><body>
    <div id="outer"><span id="first"></span><span id="second"></span></div>
    <p id="last"></p>
    </body></html>"""

    assert extract(html, [("//p | //span", "xpath")]) == [
        [
            '<span id="first"></span>',
            '<span id="second"></span>',
            '<p id="last"></p>',
        ]
    ]
