// rule: SEC005
// kind: vulnerable
// note: API key constant
public class Tmdb
{
    private const string ApiKey = /*expect:SEC005*/ "4f8a2c1d9e7b3a5f6c0d8e2a1b4c7d9e";
}
