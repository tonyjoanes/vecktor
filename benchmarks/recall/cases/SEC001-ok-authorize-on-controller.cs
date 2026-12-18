// rule: SEC001
// kind: safe
// note: [Authorize] on the controller covers its actions
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
[Authorize]
public class OrdersController : ControllerBase
{
    [HttpGet]
    public string List() => "orders";
}
