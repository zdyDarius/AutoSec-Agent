package com.autosec.shop.controller;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

/**
 * 漏洞 1（SQL 注入 - Verified）：sortField / keyword 直接拼接进 SQL。
 * 演示用代码，禁止用于生产。
 */
@RestController
@RequestMapping("/api/orders")
public class OrderController {

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @GetMapping("/search")
    public Map<String, Object> search(
            @RequestParam(defaultValue = "created_at") String sortField,
            @RequestParam(defaultValue = "") String keyword) {
        String sqlQuery = "SELECT id, order_no, customer, amount, status FROM orders " +
                "WHERE customer LIKE '%" + keyword + "%' ORDER BY " + sortField + " DESC";
        List<Map<String, Object>> rows = jdbcTemplate.queryForList(sqlQuery);
        return Map.of("total", rows.size(), "rows", rows);
    }
}
