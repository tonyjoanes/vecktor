// rule: SEC005
// kind: vulnerable
// note: literal bearer token passed inline
public class Client
{
    public string Header() => /*expect:SEC005*/ "Bearer abcdefghijklmnopqrstuvwxyz012345";
}
