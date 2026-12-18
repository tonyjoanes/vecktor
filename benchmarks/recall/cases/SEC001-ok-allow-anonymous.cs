// rule: SEC001
// kind: safe
// note: explicitly anonymous endpoint
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
public class HealthController : ControllerBase
{
    [HttpGet]
    [AllowAnonymous]
    public string Get() => "ok";
}
