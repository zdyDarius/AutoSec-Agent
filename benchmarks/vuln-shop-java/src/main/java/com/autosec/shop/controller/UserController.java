package com.autosec.shop.controller;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

/**
 * 干扰项（伪 SQL 注入 - Unverified）：变量名包含 sqlQuery，但使用 `?` 参数化预编译。
 * 用于验证动态 PoC 能排除静态误报。
 */
@RestController
@RequestMapping("/api/users")
public class UserController {

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @GetMapping("/{userId}")
    public Map<String, Object> detail(@PathVariable Long userId) {
        String sqlQuery = "SELECT id, username, role FROM users WHERE id = ?";
        List<Map<String, Object>> rows = jdbcTemplate.queryForList(sqlQuery, userId);
        return Map.of("total", rows.size(), "rows", rows);
    }
}
