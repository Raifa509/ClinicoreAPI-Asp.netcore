using ClinicoreApi.DTOs.Admin;
using ClinicoreApi.Models;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;

[ApiController]
[Route("api/admin/users")]
[Authorize(Roles = UserRoles.Admin)]
public class AdminUsersController : ControllerBase
{
    private readonly UserManager<AppUser> _userManager;
    public AdminUsersController(UserManager<AppUser> userManager)
    {
        _userManager = userManager;
    }

    // receive the data
    [HttpPost]
    public async Task<IActionResult> CreateUser(CreateUserDto request)
    {
        // if username already exist
        var exisitingUser = await _userManager.FindByNameAsync(request.UserName);
        if (exisitingUser != null)
        {
            return BadRequest(new { message = "Username already exists." });
        }

        // allow creation of doctor and receptionist
        if (request.Role != UserRoles.Doctor && request.Role != UserRoles.Receptionist)
        {
            return BadRequest(new { message = "Invalid Role." });
        }

        // create object for the Appuser class
        var user = new AppUser
        {
            FirstName = request.FirstName.Trim(),
            LastName = request.LastName.Trim(),
            UserName = request.UserName.Trim(),
            IsActive = true,
            MustChangePassword = true,
            CreatedAt = DateTime.UtcNow
        };

        // create the user in db
        var result = await _userManager.CreateAsync(
          user,
          request.TemporaryPassword
        );

        if (!result.Succeeded)
        {
            return BadRequest(new
            {
                message = "User creation failed",
                errors = result.Errors.Select(e => e.Description)
            });
        }

        // assign the role
        var roleResult = await _userManager.AddToRoleAsync(
            user,
            request.Role
        );

        if (!roleResult.Succeeded)
        {
            await _userManager.DeleteAsync(user);
            return BadRequest(new { message = "Role assignement failed" });
        }

        // return success
        return Ok(new
        {
            message = "User created successfully"
        });
    }


    [HttpGet]
    public async Task<IActionResult> GetAllUsers(
    int page = 1,
    int pageSize = 10,
    string? search = null)
    {
        // Start with all users
        var query = _userManager.Users.AsQueryable();

        // Apply search filter
        if (!string.IsNullOrWhiteSpace(search))
        {
            search = search.Trim();

            query = query.Where(u =>
                u.FirstName.Contains(search) ||
                u.LastName.Contains(search) ||
                u.UserName!.Contains(search));
        }

        // Get total count BEFORE pagination
        var totalCount = await query.CountAsync();

        // Get users for the current page
        var users = await query
            .OrderBy(u => u.FirstName)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .ToListAsync();

        var usersList = new List<UserResponseDto>();

        foreach (var user in users)
        {
            var roles = await _userManager.GetRolesAsync(user);

            usersList.Add(new UserResponseDto
            {
                Id = user.Id,
                FirstName = user.FirstName,
                LastName=user.LastName,
                UserName = user.UserName!,
                Role = roles.FirstOrDefault() ?? "",
                IsActive = user.IsActive,
                CreatedAt = user.CreatedAt,
                LastLoginAt = user.LastLoginAt
            });
        }

        return Ok(new
        {
            users = usersList,
            totalCount,
            page,
            pageSize
        });
    }

    [HttpPatch("{id}/status")]
    public async Task<IActionResult> UpdateActive(string id)
    {

        var existingUser = await _userManager.FindByIdAsync(id);
        if (existingUser == null)
        {

            return NotFound(new { message = "User doesn't exist" });
        }

        existingUser.IsActive = false;
        var result = await _userManager.UpdateAsync(existingUser);
        if (!result.Succeeded)
        {
            return BadRequest(new
            {
                message = "Failed to deactivate user"
            });
        }

        return Ok(new
        {
            message = "User deactivated successfully"
        });

    }

    [HttpDelete("{id}/remove")]
    public async Task<IActionResult> RemoveUser(string id)
    {
        var existingUser = await _userManager.FindByIdAsync(id);
        if (existingUser == null)
        {
            return NotFound(new { message = "User doesn't exist" });
        }
        var result = await _userManager.DeleteAsync(existingUser);
        if (!result.Succeeded)
        {
            return BadRequest(new
            {
                message = "Failed to delete user"
            });
        }
        return Ok(new
        {
           message="Deleted user successfully" 
        });

    }
}