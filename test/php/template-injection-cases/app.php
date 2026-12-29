<?php
use Twig\Environment;
use Twig\Loader\ArrayLoader;
use Illuminate\Support\Facades\Blade;

function vuln_twig_create() {
    $tpl = $_GET['tpl'];
    $twig = new Environment(new ArrayLoader([]));
    return $twig->createTemplate($tpl)->render([]);
}

function vuln_blade_render() {
    $tpl = $_GET['tpl'];
    return Blade::render($tpl);
}

function vuln_blade_compile() {
    $tpl = $_POST['tpl'];
    return Blade::compileString($tpl);
}

function safe_twig_render() {
    $twig = new Environment(new ArrayLoader([]));
    return $twig->render('index.html.twig', ['name' => $_GET['name']]);
}
