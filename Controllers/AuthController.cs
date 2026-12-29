
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using ClinicoreApi.Models;
using ClinicoreAPI.DTOs.Auth;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.IdentityModel.Tokens;

[ApiController]
[Route("api/auth")]
public class AuthController : ControllerBase
{
    private readonly UserManager<AppUser> _userManager;
    private readonly IConfiguration _configuration;

    public AuthController(UserManager<AppUser> userManager, IConfiguration configuration)
    {
        _userManager = userManager;
        _configuration = configuration;
    }

    [HttpPost]
    public async Task<IActionResult> Login(LoginDto dto)
    {
        // find user
        var user = await _userManager.FindByNameAsync(dto.Username);
        if (user == null)
        {
            return Unauthorized("Invalid username or password");
        }

        // check password
        var passwordValid = await _userManager.CheckPasswordAsync(user, dto.Password);
        if (!passwordValid)
        {
            return Unauthorized("Invalid username or password");
        }

        // check active
        if (!user.IsActive)
        {
            return Unauthorized("Your account is inactive");
        }
        // get user's role
        var roles = await _userManager.GetRolesAsync(user);
        var role = roles.FirstOrDefault();
        // create claim
        var claims = new List<Claim>
        {
          new Claim(ClaimTypes.NameIdentifier,user.Id),
          new Claim(ClaimTypes.Name,user.UserName!)
        };

        foreach (var r in roles)
        {
            claims.Add(new Claim(ClaimTypes.Role, r));
        }

        // update last login
        user.LastLoginAt = DateTime.UtcNow;
        await _userManager.UpdateAsync(user);

        // get jwt settings
        var key = new SymmetricSecurityKey(
            Encoding.UTF8.GetBytes(_configuration["Jwt:SecretKey"]!)
        );
        var credentials = new SigningCredentials(
            key,
            SecurityAlgorithms.HmacSha256
        );

        // create token
        var token = new JwtSecurityToken(
            issuer: _configuration["Jwt:Issuer"],
            audience: _configuration["Jwt:Audience"],
            claims: claims,
            expires: DateTime.UtcNow.AddMinutes(
                Convert.ToDouble(_configuration["Jwt:ExpiryMinutes"])
            ),
            signingCredentials: credentials
        );

        var jwtToken = new JwtSecurityTokenHandler().WriteToken(token);

        return Ok(new
        {
            message = "Login Successful.",
            token = jwtToken,
            userId = user.Id,
            FirstName = user.FirstName,
            LastName = user.LastName,
            userName = user.UserName,
            roles = role,
            mustChangePassword = user.MustChangePassword

        });
    }

    [HttpGet("me")]
    [Authorize]
    public async Task<IActionResult> GetCurrentUser()
    {
        // get user id from jwt token
        var userId = User.FindFirstValue(ClaimTypes.NameIdentifier);
        if (string.IsNullOrEmpty(userId))
        {
            return Unauthorized("Invalid token");
        }
        //find user in db
        var user = await _userManager.FindByIdAsync(userId);
        if (user == null)
        {
            return NotFound("User not found");
        }

        // check if the account is active
        if (!user.IsActive)
        {
            return Unauthorized("Your account is inactive");
        }
        // get user roles
        var roles = await _userManager.GetRolesAsync(user);
        var userRole = roles.FirstOrDefault();

        return Ok(new
        {
            userId = user.Id,
            firstName = user.FirstName,
            lastName = user.LastName,
            userName = user.UserName,
            role = userRole,
            isActive = user.IsActive,
            mustChangePassword = user.MustChangePassword,
            lastLoginAt = user.LastLoginAt
        });
    }

    [HttpPost("change-password")]
    [Authorize]
    public async Task<IActionResult> ChangePassword(ChangePasswordDto dto)
    {
        // get the logged-in user's id from jwt
        var userId = User.FindFirstValue(ClaimTypes.NameIdentifier);
        if (string.IsNullOrEmpty(userId))
        {
            return Unauthorized(new { message = "Invalid Token" });
        }

        // find the user
        var user = await _userManager.FindByIdAsync(userId);
        if (user == null)
            return NotFound(new { message = "User not found." });

        if (!user.IsActive)
            return Unauthorized(new { message = "Your account is inactive." });

        if (dto.NewPassword != dto.ConfirmPassword)
        {
            return BadRequest(new
            {
                message = "New passwords do not match."
            });
        }

        if (dto.NewPassword == dto.CurrentPassword)
        {
            return BadRequest(new
            {
                message = "New password must be different from current password."
            });
        }

        var result = await _userManager.ChangePasswordAsync(
            user,
            dto.CurrentPassword,
            dto.NewPassword
        );

        if (!result.Succeeded)
        {
            return BadRequest(new
            {
                errors = result.Errors.Select(e => e.Description)
            });
        }
        user.MustChangePassword = false;
        var updateResult = await _userManager.UpdateAsync(user);

        if (!updateResult.Succeeded)
        {
            return StatusCode(500, new
            {
                errors = updateResult.Errors.Select(e => e.Description)
            });
        }

        return Ok(new
        {
            message = "Password changed successfully."
        });

    }
}




