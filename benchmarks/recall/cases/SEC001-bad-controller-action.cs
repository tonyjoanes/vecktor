// rule: SEC001
// kind: vulnerable
// note: controller action with an HTTP verb and no authorization intent
using Microsoft.AspNetCore.Mvc;
public class OrdersController : ControllerBase
{
    [HttpGet]
    public string /*expect:SEC001*/ List() => "orders";
}
