package com.autosec.shop.controller;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * 漏洞 2（任意文件上传 - Verified）：只校验 Content-Type，不校验后缀名，
 * 且直接保存到 Web 可访问目录。
 */
@RestController
@RequestMapping("/api/admin")
public class AdminProductController {

    private static final String UPLOAD_DIR = "/data/uploads";

    @PostMapping("/upload")
    public ResponseEntity<?> upload(@RequestParam("file") MultipartFile file) throws Exception {
        String contentType = file.getContentType();
        if (contentType == null || !contentType.startsWith("image/")) {
            return ResponseEntity.badRequest().body("only image content-type allowed");
        }
        Path target = new File(UPLOAD_DIR, file.getOriginalFilename()).toPath();
        Files.createDirectories(target.getParent());
        file.transferTo(target);
        return ResponseEntity.ok().body("uploaded: " + target);
    }
}
